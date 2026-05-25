"""
Security Monitor — analiza conexiones TCP activas, puertos en escucha
y claves de persistencia en el registro de Windows.
MODO SIMULACIÓN: solo reporta, nunca modifica el registro ni mata conexiones.
"""

import subprocess
import json
import re
from pathlib import Path
from collections import defaultdict
from typing import Optional

ROOT_DIR       = Path(__file__).resolve().parents[1]
WHITELIST_PATH = ROOT_DIR / "config" / "whitelist.json"

REGISTRY_RUN_KEYS = [
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
]

# ── Base de conocimiento de IPs/rangos conocidos ───────────────────────────────
IP_KNOWLEDGE = {
    # Anthropic
    "160.79.104.": "Anthropic API (claude.ai)",
    # Google / GCP
    "142.250.": "Google LLC",
    "142.251.": "Google LLC",
    "34.149.":  "Google Cloud Platform",
    "34.54.":   "Google Cloud Platform",
    "35.186.":  "Google Cloud Platform",
    "35.190.":  "Google Cloud Platform",
    "192.178.": "Google LLC",
    # Amazon AWS
    "3.218.":   "Amazon AWS",
    "52.96.":   "Microsoft / Office 365",
    # Cloudflare
    "104.18.":  "Cloudflare CDN",
    "104.16.":  "Cloudflare CDN",
    # NordVPN infraestructura
    "192.0.0.":  "NordVPN infraestructura",
}

# Puertos estándar que no son sospechosos
COMMON_SAFE_PORTS = {
    80, 443, 8080, 8443,    # HTTP/HTTPS
    53,                      # DNS
    5228,                    # Google FCM / Firebase push
    5353,                    # mDNS
    3389,                    # RDP (alertar si externo)
    1900,                    # UPnP
}

# Puertos en escucha locales conocidos/normales
KNOWN_LISTEN_PORTS = {
    135:   "RPC Endpoint Mapper (Windows)",
    139:   "NetBIOS Session (Samba/SMB)",
    445:   "SMB File Sharing",
    5040:  "Windows Data Sharing Service",
    5357:  "Web Services Discovery (WSD)",
    7680:  "Windows Update Delivery Optimization",
    9247:  "NordVPN servicio local",
    9528:  "Goodix Fingerprint Service (Lenovo)",
    27015: "Apple Mobile Device Service / Steam port",
}

SUSPICIOUS_PORTS_REMOTE = {
    4444, 1337, 31337, 6666, 6667,
    9001, 9030,             # Tor
    1080, 3128,             # proxies
    8884,                   # MQTT no estándar (NordVPN lo usa — marcar INFO)
}

TCP_STATES = {
    1: "Closed", 2: "Listen", 3: "SynSent", 4: "SynReceived",
    5: "Established", 6: "FinWait1", 7: "FinWait2", 8: "CloseWait",
    9: "Closing", 10: "LastAck", 11: "TimeWait", 12: "DeleteTCB",
}


def _load_whitelist() -> dict:
    with open(WHITELIST_PATH, encoding="utf-8") as f:
        return json.load(f)


def _run_ps(script: str) -> str:
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=30
    )
    return result.stdout.strip()


def _resolve_pid_map() -> dict[int, str]:
    """Obtiene el mapa PID→nombre en una sola llamada PowerShell."""
    raw = _run_ps(
        "Get-Process | ForEach-Object { \"$($_.Id)=$($_.Name)\" }"
    )
    pid_map: dict[int, str] = {}
    for line in raw.splitlines():
        if "=" in line:
            pid_str, name = line.split("=", 1)
            try:
                pid_map[int(pid_str.strip())] = name.strip()
            except ValueError:
                continue
    return pid_map


def _classify_ip(ip: str) -> tuple[str, bool]:
    """
    Retorna (etiqueta, es_privada).
    Clasifica IPs privadas, loopback y públicas conocidas.
    """
    if not ip or ip in ("0.0.0.0", "::", "::1"):
        return ("Bind-all / IPv6 any", True)
    if ip.startswith("127."):
        return ("Loopback (local)", True)
    if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                       "172.19.", "172.2", "172.3")):
        # 10.5.x es la interfaz virtual de NordVPN
        label = "VPN virtual (NordVPN)" if ip.startswith("10.5.") else "Red local (LAN)"
        return (label, True)
    for prefix, org in IP_KNOWLEDGE.items():
        if ip.startswith(prefix):
            return (org, False)
    return ("IP pública desconocida", False)


def _is_suspicious_port(port: int, state_id: int, proc_name: str) -> Optional[str]:
    """Retorna motivo de alerta o None si está limpio."""
    if port in SUSPICIOUS_PORTS_REMOTE:
        # Excepción conocida: NordVPN usa 8884 para MQTT de control
        if port == 8884 and "nord" in proc_name.lower():
            return None
        return f"Puerto remoto inusual: {port}"
    return None


# ── API pública ────────────────────────────────────────────────────────────────

def get_active_connections() -> list[dict]:
    """
    Captura conexiones TCP activas + puertos en escucha.
    Enriquece con nombre de proceso y clasificación de IP en una sola pasada.
    """
    pid_map = _resolve_pid_map()

    raw_json = _run_ps(
        "Get-NetTCPConnection -ErrorAction SilentlyContinue | "
        "Where-Object { $_.State -in @(2,5,8,11) } | "
        "Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | "
        "ConvertTo-Json -Depth 2"
    )
    if not raw_json:
        return []

    data = json.loads(raw_json)
    connections = data if isinstance(data, list) else [data]

    enriched = []
    for conn in connections:
        pid        = conn.get("OwningProcess", 0)
        proc_name  = pid_map.get(pid, f"PID-{pid}" if pid else "sistema")
        state_id   = conn.get("State", 0)
        rem_addr   = conn.get("RemoteAddress", "")
        rem_port   = conn.get("RemotePort", 0)
        loc_addr   = conn.get("LocalAddress", "")
        loc_port   = conn.get("LocalPort", 0)

        rem_label, rem_private = _classify_ip(rem_addr)
        loc_label, loc_private = _classify_ip(loc_addr)

        alert_reason = _is_suspicious_port(rem_port, state_id, proc_name) if not rem_private else None

        enriched.append({
            "pid":           pid,
            "process":       proc_name,
            "local_addr":    loc_addr,
            "local_port":    loc_port,
            "local_label":   loc_label,
            "remote_addr":   rem_addr,
            "remote_port":   rem_port,
            "remote_label":  rem_label,
            "remote_private": rem_private,
            "state":         TCP_STATES.get(state_id, f"state-{state_id}"),
            "state_id":      state_id,
            "alert":         alert_reason,
        })

    return enriched


def analyze_connections() -> dict:
    """
    Clasifica conexiones en: limpias, alertas, escucha local, internas.
    """
    wl              = _load_whitelist()
    always_trusted  = {p.lower() for p in wl["network_policy"]["always_trusted_processes"]}
    wl_procs        = set()
    for cat in wl["protected_processes"].values():
        if isinstance(cat, list):
            for p in cat:
                wl_procs.add(p.lower())

    connections = get_active_connections()

    listen_ports: list[dict] = []
    external_clean: list[dict] = []
    internal: list[dict] = []
    alerts: list[dict] = []

    for conn in connections:
        proc_lower = conn["process"].lower()
        is_trusted = (
            proc_lower in always_trusted or
            proc_lower in wl_procs or
            (proc_lower + ".exe") in wl_procs
        )

        # Puerto en escucha (sin conexión remota real)
        if conn["state_id"] == 2:
            listen_ports.append(conn)
            continue

        # Comunicación interna (loopback o VPN local)
        if conn["remote_private"]:
            internal.append(conn)
            continue

        # Conexión externa — verificar alertas
        if conn.get("alert") and not is_trusted:
            conn["trusted"] = False
            alerts.append(conn)
        else:
            conn["trusted"] = is_trusted
            external_clean.append(conn)

    return {
        "total":          len(connections),
        "listen_ports":   listen_ports,
        "external_clean": external_clean,
        "internal":       internal,
        "alerts":         alerts,
        "simulate":       True,
    }


def get_external_by_process(connections: list[dict]) -> dict[str, list[dict]]:
    """Agrupa conexiones externas por proceso para el reporte."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for c in connections:
        groups[c["process"]].append(c)
    return dict(groups)


# ── Registro de Windows ────────────────────────────────────────────────────────

def scan_registry_persistence() -> list[dict]:
    wl       = _load_whitelist()
    wl_procs = set()
    for cat in wl["protected_processes"].values():
        if isinstance(cat, list):
            for p in cat:
                wl_procs.add(p.lower())

    entries = []
    for key_path in REGISTRY_RUN_KEYS:
        script = (
            f"Get-ItemProperty -Path '{key_path}' -ErrorAction SilentlyContinue | "
            f"Select-Object * -ExcludeProperty PS* | ConvertTo-Json -Depth 2"
        )
        raw = _run_ps(script)
        if not raw or raw.strip() == "null":
            continue
        try:
            props = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(props, dict):
            continue

        for value_name, value_data in props.items():
            if not isinstance(value_data, str):
                continue
            exe_name = _extract_exe(value_data)
            trusted  = exe_name.lower() in wl_procs or (exe_name.lower() + ".exe") in wl_procs
            entries.append({
                "key":       key_path,
                "name":      value_name,
                "command":   value_data,
                "exe":       exe_name,
                "trusted":   trusted,
                "risk":      "BAJO" if trusted else "REVISAR",
            })

    return entries


def _extract_exe(cmd: str) -> str:
    m = re.search(r'[\\/]?([^\\/\s"\']+\.exe)', cmd, re.IGNORECASE)
    return m.group(1).lower() if m else cmd.split()[-1].lower()


# ── Reporte ────────────────────────────────────────────────────────────────────

def print_security_report(report: dict, reg_entries: list[dict]) -> None:
    W   = 74
    SEP = "+" + "-" * W + "+"
    HDR = "+" + "=" * W + "+"

    def row(s):  print(f"| {s:<{W-1}}|")
    def hdr(s):  print(f"| {s.center(W-1)}|")
    def blank(): row("")

    # ── HEADER ──────────────────────────────────────────────────
    print(); print(HDR)
    hdr("SysAdmin Agent v1.0  --  REPORTE DE SEGURIDAD DE RED")
    hdr(f"dry_run=True  |  Total conexiones capturadas: {report['total']}")
    print(HDR)

    # ── ALERTAS ────────────────────────────────────────────────
    alerts = report["alerts"]
    print(); print(HDR)
    hdr(f"[{'!! ALERTAS !!' if alerts else 'OK'}]  CONEXIONES SOSPECHOSAS: {len(alerts)}")
    print(SEP)
    if alerts:
        for c in alerts:
            row(f"  [!!] {c['process']:<22} PID {c['pid']}")
            row(f"       {c['local_addr']}:{c['local_port']} -> {c['remote_addr']}:{c['remote_port']}")
            row(f"       Destino : {c['remote_label']}")
            row(f"       Motivo  : {c['alert']}")
            row(f"       Estado  : {c['state']}")
            blank()
    else:
        row("  [OK] Sin conexiones sospechosas detectadas.")
    print(SEP)

    # ── CONEXIONES EXTERNAS ────────────────────────────────────
    external = report["external_clean"]
    by_proc  = get_external_by_process(external)
    print(); print(HDR)
    hdr(f"CONEXIONES EXTERNAS ACTIVAS  ({len(external)} conexiones / {len(by_proc)} procesos)")
    print(SEP)
    row(f"  {'Proceso':<26} {'Destino':<24} {'IP remota':<18} {'Puerto':>5}  Estado")
    print(SEP)
    for proc, conns in sorted(by_proc.items(), key=lambda x: -len(x[1])):
        # Agrupa por IP destino para no saturar el reporte
        ip_groups: dict[str, list[dict]] = defaultdict(list)
        for c in conns:
            ip_groups[c["remote_addr"]].append(c)
        # Primera línea: nombre + primer destino
        for i, (ip, group) in enumerate(sorted(ip_groups.items())):
            label  = group[0]["remote_label"]
            port   = group[0]["remote_port"]
            state  = group[0]["state"]
            cnt    = len(group)
            prefix = f"  {proc:<26}" if i == 0 else f"  {'':26}"
            suf    = f" x{cnt}" if cnt > 1 else "   "
            row(f"{prefix} {label:<24} {ip:<18} {port:>5}{suf}  {state}")
        blank()
    print(SEP)

    # ── PUERTOS EN ESCUCHA ─────────────────────────────────────
    listen = report["listen_ports"]
    # Filtrar duplicados de IPv4/IPv6 por puerto
    seen_ports: set[int] = set()
    unique_listen = []
    for c in sorted(listen, key=lambda x: x["local_port"]):
        if c["local_port"] not in seen_ports:
            seen_ports.add(c["local_port"])
            unique_listen.append(c)

    print(); print(HDR)
    hdr(f"PUERTOS EN ESCUCHA  ({len(unique_listen)} puertos abiertos localmente)")
    print(SEP)
    row(f"  {'Puerto':>6}  {'Proceso':<28}  {'Descripcion'}")
    print(SEP)
    for c in unique_listen:
        port  = c["local_port"]
        proc  = c["process"]
        desc  = KNOWN_LISTEN_PORTS.get(port, "Sin descripcion conocida")
        flag  = "  " if port in KNOWN_LISTEN_PORTS else "[?]"
        row(f"  {flag} {port:>5}  {proc:<28}  {desc}")
    print(SEP)

    # ── TRÁFICO INTERNO ────────────────────────────────────────
    internal = report["internal"]
    # Mostrar solo procesos únicos con conteo, no cada socket
    internal_procs: dict[str, int] = defaultdict(int)
    for c in internal:
        internal_procs[c["process"]] += 1
    print(); print(HDR)
    hdr(f"TRAFICO INTERNO / LOOPBACK  ({len(internal)} conexiones)")
    print(SEP)
    row(f"  {'Proceso':<30}  {'Conexiones internas':>20}  Nota")
    print(SEP)
    for proc, cnt in sorted(internal_procs.items(), key=lambda x: -x[1]):
        note = "IPC multi-proceso (normal)" if proc in ("chrome", "msedgewebview2") else ""
        row(f"  {proc:<30}  {cnt:>20}  {note}")
    print(SEP)

    # ── REGISTRO DE WINDOWS ────────────────────────────────────
    risky_reg = [e for e in reg_entries if not e["trusted"]]
    print(); print(HDR)
    hdr(f"PERSISTENCIA EN REGISTRO  ({len(reg_entries)} entradas / {len(risky_reg)} a revisar)")
    print(SEP)
    if not reg_entries:
        row("  Sin entradas de autoarranque encontradas.")
    for e in reg_entries:
        tag = "[OK]   " if e["trusted"] else "[REV]  "
        row(f"  {tag} {e['name']:<35}  {e['exe']}")
        if not e["trusted"]:
            row(f"         Clave   : {e['key']}")
            row(f"         Comando : {e['command'][:65]}")
    print(SEP)

    # ── FOOTER ─────────────────────────────────────────────────
    print(); print(HDR)
    hdr("[SIMULACION ACTIVA]  dry_run=True  --  Ningun cambio fue realizado.")
    hdr("Todo el trafico rastreado es de solo lectura via Get-NetTCPConnection.")
    print(HDR); print()
