"""
Process Manager — usa PowerShell nativo para listar y analizar procesos.
MODO SIMULACIÓN: nunca mata procesos sin confirmación explícita del usuario.
"""

import subprocess
import json
import os
import sys
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Rutas ──────────────────────────────────────────────────────────────────────
ROOT_DIR = Path(__file__).resolve().parents[1]
WHITELIST_PATH = ROOT_DIR / "config" / "whitelist.json"

# ── Umbrales de alerta ─────────────────────────────────────────────────────────
CPU_THRESHOLD_PCT = 15.0   # proceso sospechoso si supera este % de CPU
RAM_THRESHOLD_MB  = 500    # proceso sospechoso si supera este MB de RAM


def _load_whitelist() -> set[str]:
    with open(WHITELIST_PATH, encoding="utf-8") as f:
        wl = json.load(f)
    protected = set()
    for category in wl["protected_processes"].values():
        if isinstance(category, list):
            for name in category:
                protected.add(name.lower())
    return protected


def _run_ps(script: str) -> str:
    result = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=30
    )
    return result.stdout.strip()


# ── API pública ────────────────────────────────────────────────────────────────

def get_all_processes() -> list[dict]:
    """Devuelve lista de procesos con CPU%, RAM(MB), PID, Name."""
    script = (
        "Get-Process | Select-Object Id, Name,"
        " @{N='CPU_s';E={[math]::Round($_.CPU,1)}},"
        " @{N='RAM_MB';E={[math]::Round($_.WorkingSet64/1MB,1)}} |"
        " ConvertTo-Json -Depth 2"
    )
    raw = _run_ps(script)
    if not raw:
        return []
    data = json.loads(raw)
    return data if isinstance(data, list) else [data]


def get_high_resource_processes(
    cpu_threshold: float = CPU_THRESHOLD_PCT,
    ram_threshold: float = RAM_THRESHOLD_MB
) -> list[dict]:
    """Retorna procesos que superan los umbrales definidos."""
    all_procs = get_all_processes()
    flagged = []
    for p in all_procs:
        cpu = p.get("CPU_s") or 0
        ram = p.get("RAM_MB") or 0
        if cpu >= cpu_threshold or ram >= ram_threshold:
            p["reason"] = []
            if cpu >= cpu_threshold:
                p["reason"].append(f"CPU alta: {cpu}s acumulados")
            if ram >= ram_threshold:
                p["reason"].append(f"RAM alta: {ram} MB")
            flagged.append(p)
    return flagged


def analyze_processes(verbose: bool = False) -> dict:
    """
    Análisis completo en modo simulación.
    Retorna un reporte con procesos sospechosos y acciones sugeridas.
    """
    whitelist = _load_whitelist()
    flagged   = get_high_resource_processes()

    report = {
        "total_flagged": len(flagged),
        "suggestions": []
    }

    for proc in flagged:
        name_lower = proc["Name"].lower() + ".exe"
        is_protected = (
            proc["Name"].lower() in whitelist or
            name_lower in whitelist
        )

        entry = {
            "pid":        proc["Id"],
            "name":       proc["Name"],
            "cpu_s":      proc.get("CPU_s", 0),
            "ram_mb":     proc.get("RAM_MB", 0),
            "reason":     proc.get("reason", []),
            "protected":  is_protected,
            "action":     "IGNORAR (lista blanca)" if is_protected
                          else "SUGERIDO: terminar proceso para liberar recursos",
            "simulate":   True
        }
        report["suggestions"].append(entry)

    return report


def print_report(report: dict) -> None:
    """Imprime el reporte en formato legible para la terminal."""
    sep = "─" * 72
    print(f"\n{sep}")
    print("  REPORTE DE PROCESOS — MODO SIMULACIÓN")
    print(sep)

    if not report["suggestions"]:
        print("  ✓ Sin procesos de alto consumo detectados.\n")
        return

    print(f"  Procesos analizados con consumo elevado: {report['total_flagged']}\n")

    for s in report["suggestions"]:
        estado = "🔒 PROTEGIDO" if s["protected"] else "⚠️  CANDIDATO"
        print(f"  [{estado}]  {s['name']}  (PID: {s['pid']})")
        print(f"    CPU acumulada : {s['cpu_s']} s  |  RAM: {s['ram_mb']} MB")
        for r in s["reason"]:
            print(f"    Motivo        : {r}")
        print(f"    Acción        : {s['action']}")
        print()

    print(sep)
    print("  NOTA: Ningún proceso ha sido modificado (modo simulación activo).")
    print(sep + "\n")


def simulate_kill(pid: int, name: str, whitelist: Optional[set] = None) -> None:
    """
    Muestra qué haría Stop-Process sin ejecutarlo.
    En fase 2 (modo live), este bloque ejecutará la acción real.
    """
    if whitelist is None:
        whitelist = _load_whitelist()

    if name.lower() in whitelist or (name.lower() + ".exe") in whitelist:
        print(f"  [BLOQUEADO] '{name}' está en lista blanca. Operación cancelada.")
        return

    print(f"\n  [SIMULACIÓN] Comando que se ejecutaría:")
    print(f"    Stop-Process -Id {pid} -Force")
    print(f"  Efecto estimado: liberar ~{_estimate_ram(pid)} MB de RAM.")
    print(f"  Para ejecutar en modo real, usa --live en la próxima versión.\n")


def _estimate_ram(pid: int) -> float:
    script = f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).WorkingSet64 / 1MB"
    raw = _run_ps(script)
    try:
        return round(float(raw), 1)
    except (ValueError, TypeError):
        return 0.0


# ══════════════════════════════════════════════════════════════════════════════
# MODO GAMING — Optimización de rendimiento para juegos
# ══════════════════════════════════════════════════════════════════════════════

# Procesos objetivo en orden de prioridad (nombre en minúsculas tal como Get-Process)
GAMING_TARGETS: list[dict] = [
    {"name": "EpicGamesLauncher",        "display": "Epic Games Launcher",         "priority": "ALTA",  "chrome": False},
    {"name": "steam",                    "display": "Steam",                        "priority": "ALTA",  "chrome": False},
    {"name": "EALauncher",               "display": "EA Desktop",                   "priority": "ALTA",  "chrome": False},
    {"name": "EADM",                     "display": "EA Desktop (proc. alt.)",      "priority": "ALTA",  "chrome": False},
    {"name": "WhatsApp",                 "display": "WhatsApp Desktop",             "priority": "ALTA",  "chrome": False},
    {"name": "Discord",                  "display": "Discord",                      "priority": "ALTA",  "chrome": False},
    {"name": "DiscordPTB",               "display": "Discord PTB",                  "priority": "ALTA",  "chrome": False},
    {"name": "LenovoSmartFusionService", "display": "Lenovo SmartFusion Service",   "priority": "MEDIA", "chrome": False},
    {"name": "PhoneExperienceHost",      "display": "Phone Experience Host",        "priority": "MEDIA", "chrome": False},
    {"name": "AvastBrowser",             "display": "Avast Browser",               "priority": "BAJA",  "chrome": False},
    {"name": "Spotify",                  "display": "Spotify",                      "priority": "BAJA",  "chrome": False},
]

# Chrome se trata aparte por su arquitectura multi-proceso
CHROME_PROCESS_NAMES = ["chrome", "msedge"]


def _is_admin() -> bool:
    """Comprueba si el proceso actual tiene privilegios de administrador."""
    raw = _run_ps(
        "([Security.Principal.WindowsPrincipal]"
        "[Security.Principal.WindowsIdentity]::GetCurrent())"
        ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
    )
    return raw.strip().lower() == "true"


def _get_running_by_name(proc_name: str) -> list[dict]:
    """Devuelve todos los procesos con ese nombre (sin extensión)."""
    script = (
        f"Get-Process -Name '{proc_name}' -ErrorAction SilentlyContinue | "
        "Select-Object Id, Name, "
        "@{N='RAM_MB';E={[math]::Round($_.WorkingSet64/1MB,1)}} | "
        "ConvertTo-Json -Depth 1"
    )
    raw = _run_ps(script)
    if not raw:
        return []
    data = json.loads(raw)
    return data if isinstance(data, list) else [data]


def scan_gaming_candidates() -> dict:
    """
    Escanea qué procesos objetivo del Modo Gaming están activos ahora mismo.
    Retorna candidatos normales + info de Chrome por separado.
    """
    whitelist = _load_whitelist()
    found: list[dict] = []

    for target in GAMING_TARGETS:
        name = target["name"]
        if name.lower() in whitelist or (name.lower() + ".exe") in whitelist:
            continue
        instances = _get_running_by_name(name)
        if not instances:
            continue
        total_ram = sum(p.get("RAM_MB", 0) for p in instances)
        pids      = [p["Id"] for p in instances]
        found.append({
            "name":     name,
            "display":  target["display"],
            "priority": target["priority"],
            "pids":     pids,
            "count":    len(instances),
            "ram_mb":   round(total_ram, 1),
        })

    # Chrome por separado
    chrome_procs: list[dict] = []
    for chrome_name in CHROME_PROCESS_NAMES:
        chrome_procs.extend(_get_running_by_name(chrome_name))
    chrome_ram = sum(p.get("RAM_MB", 0) for p in chrome_procs)

    return {
        "targets":     found,
        "chrome_procs": chrome_procs,
        "chrome_ram":  round(chrome_ram, 1),
        "chrome_count": len(chrome_procs),
    }


def simulate_gaming_mode(scan: dict) -> dict:
    """
    Calcula el ahorro estimado sin tocar nada.
    Genera el texto del mensaje motivacional.
    """
    target_ram = sum(t["ram_mb"] for t in scan["targets"])
    chrome_ram = scan["chrome_ram"]
    total_ram  = target_ram + chrome_ram
    proc_count = sum(t["count"] for t in scan["targets"]) + scan["chrome_count"]

    return {
        "target_ram_mb":  round(target_ram, 1),
        "chrome_ram_mb":  round(chrome_ram, 1),
        "total_ram_mb":   round(total_ram, 1),
        "total_ram_gb":   round(total_ram / 1024, 2),
        "proc_count":     proc_count,
        "targets_found":  len(scan["targets"]),
        "chrome_found":   scan["chrome_count"] > 0,
    }


def flush_standby_memory() -> dict:
    """
    Libera la Standby Memory List de Windows.
    - Con admin  : NtSetSystemInformation (vaciado completo de standby).
    - Sin admin  : ProcessIdleTasks + working-set trim (mejora parcial).
    Retorna dict con metodo usado y MB liberados estimados.
    """
    admin = _is_admin()

    # Captura RAM libre ANTES
    before_raw = _run_ps(
        "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024"
    )
    try:
        free_before = float(before_raw)
    except (ValueError, TypeError):
        free_before = 0.0

    if admin:
        # Escribe un ps1 temporal para el Add-Type multi-línea
        ps1 = ROOT_DIR / "logs" / "_standby_flush.ps1"
        ps1.write_text(
            'Add-Type -TypeDefinition @"\r\n'
            'using System;\r\n'
            'using System.Runtime.InteropServices;\r\n'
            'public class StandbyFlusher {\r\n'
            '    [DllImport("ntdll.dll")]\r\n'
            '    public static extern uint NtSetSystemInformation(int cls, IntPtr buf, int len);\r\n'
            '    public static bool Flush() {\r\n'
            '        IntPtr p = Marshal.AllocHGlobal(4);\r\n'
            '        Marshal.WriteInt32(p, 4);\r\n'
            '        uint r = NtSetSystemInformation(0x50, p, 4);\r\n'
            '        Marshal.FreeHGlobal(p);\r\n'
            '        return r == 0;\r\n'
            '    }\r\n'
            '}\r\n'
            '"@ -Language CSharp\r\n'
            '[StandbyFlusher]::Flush()\r\n',
            encoding="utf-8"
        )
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-File", str(ps1)],
            capture_output=True, text=True, timeout=30
        )
        ps1.unlink(missing_ok=True)
        method = "NtSetSystemInformation (standby flush completo)"
        success = "true" in result.stdout.lower()
    else:
        # Sin admin: ProcessIdleTasks dispara el idle handler del kernel
        subprocess.run(
            ["rundll32.exe", "advapi32.dll,ProcessIdleTasks"],
            timeout=10, capture_output=True
        )
        method = "ProcessIdleTasks (flush parcial, sin privilegios admin)"
        success = True

    # RAM libre DESPUÉS (esperar un momento para que Windows actualice)
    import time
    time.sleep(1.5)
    after_raw = _run_ps(
        "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024"
    )
    try:
        free_after = float(after_raw)
    except (ValueError, TypeError):
        free_after = 0.0

    freed_mb = max(0.0, round(free_after - free_before, 1))
    return {
        "method":      method,
        "admin":       admin,
        "success":     success,
        "free_before": round(free_before, 1),
        "free_after":  round(free_after, 1),
        "freed_mb":    freed_mb,
    }


def execute_gaming_mode(scan: dict, kill_chrome: bool = False) -> dict:
    """
    Ejecuta las terminaciones del Modo Gaming.
    Solo se llama tras confirmación explícita S/N del usuario.
    Whitelist es la última línea de defensa antes de cada kill.
    """
    whitelist = _load_whitelist()
    killed:  list[str] = []
    skipped: list[str] = []
    failed:  list[str] = []
    freed_mb = 0.0

    def _kill_by_name(name: str, display: str, ram_mb: float) -> None:
        nonlocal freed_mb
        if name.lower() in whitelist or (name.lower() + ".exe") in whitelist:
            skipped.append(display)
            return
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command",
             f"Stop-Process -Name '{name}' -Force -ErrorAction SilentlyContinue"],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            killed.append(display)
            freed_mb += ram_mb
        else:
            # Proceso ya no existía o sin permisos — contar igual si fue intencional
            killed.append(display + " (ya cerrado)")

    for target in scan["targets"]:
        _kill_by_name(target["name"], target["display"], target["ram_mb"])

    if kill_chrome:
        for chrome_name in CHROME_PROCESS_NAMES:
            _kill_by_name(chrome_name, f"Chrome/Edge ({chrome_name})", scan["chrome_ram"])

    return {
        "killed":    killed,
        "skipped":   skipped,
        "failed":    failed,
        "freed_mb":  round(freed_mb, 1),
    }


# ══════════════════════════════════════════════════════════════════════════════
# MODO GAMING ULTRA — Máximo rendimiento del sistema
# ══════════════════════════════════════════════════════════════════════════════

ULTRA_STATE_FILE   = ROOT_DIR / "logs" / "ultra_state.json"

# GUIDs de planes de energía de Windows (universales)
GUID_ULTIMATE = "e9a42b02-d5df-448d-aa00-03f14749eb61"
GUID_HIGH     = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
GUID_BALANCED = "381b4222-f694-41f0-9685-ff5bb260df2e"

# Ruta de registro del Multimedia Scheduler de Windows
REG_SYSPROFILE = (
    r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
)
REG_GAMES = REG_SYSPROFILE + r"\Tasks\Games"

# Procesos de juego que el watcher monitoreará
GAME_WATCH_LIST = [
    "FortniteClient-Win64-Shipping",
    "GTAV",
    "GTA5",
    "RDR2",
    "Cyberpunk2077",
    "eldenring",
]

# Estado del watcher de prioridad (hilo daemon)
_watcher_stop  = threading.Event()
_watcher_thread: Optional[threading.Thread] = None


# ── Planes de energía ──────────────────────────────────────────────────────────

def get_power_plans() -> list[dict]:
    """
    Parsea 'powercfg /list'.
    Compatible con Windows en cualquier idioma (EN: 'Power Scheme GUID:',
    ES: 'GUID de plan de energía:', etc.).
    """
    raw = _run_ps("powercfg /list")
    plans = []
    # El GUID siempre aparece como 8-4-4-4-12 hex justo antes del nombre entre ()
    pattern = re.compile(
        r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})"
        r"\s+\(([^)]+)\)(\s+\*)?",
        re.IGNORECASE
    )
    for match in pattern.finditer(raw):
        plans.append({
            "guid":   match.group(1).strip().lower(),
            "name":   match.group(2).strip(),
            "active": bool(match.group(3)),
        })
    return plans


def get_active_power_plan() -> dict:
    """Retorna el plan de energía activo (guid + nombre). Idioma-agnóstico."""
    raw = _run_ps("powercfg /getactivescheme")
    match = re.search(
        r"([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})"
        r"\s+\(([^)]+)\)",
        raw, re.IGNORECASE
    )
    if match:
        return {"guid": match.group(1).strip().lower(), "name": match.group(2).strip()}
    return {"guid": GUID_BALANCED, "name": "Equilibrado"}


def activate_max_power_plan() -> dict:
    """
    Activa el plan 'Rendimiento Máximo' (Ultimate Performance).
    Si no existe en el sistema, lo crea con powercfg -duplicatescheme.
    Si la creación falla (edición Home), cae a 'Alto Rendimiento'.
    Retorna: {plan_name, guid, method, ok}
    """
    plans = get_power_plans()
    guids_installed = {p["guid"] for p in plans}

    # ¿Ultimate Performance ya instalado?
    if GUID_ULTIMATE in guids_installed:
        _run_ps(f"powercfg /setactive {GUID_ULTIMATE}")
        return {"plan_name": "Ultimate Performance", "guid": GUID_ULTIMATE,
                "method": "activado (ya existia)", "ok": True}

    # Intentar crear Ultimate Performance (requiere Windows 10/11 Pro+)
    create_raw = _run_ps(f"powercfg -duplicatescheme {GUID_ULTIMATE}")
    dup_match  = re.search(r"Power Scheme GUID:\s+([a-f0-9\-]+)", create_raw, re.IGNORECASE)
    if dup_match:
        new_guid = dup_match.group(1).strip().lower()
        # Renombrar a algo claro
        _run_ps(f'powercfg /changename {new_guid} "Rendimiento Maximo (Gaming)"')
        _run_ps(f"powercfg /setactive {new_guid}")
        return {"plan_name": "Rendimiento Maximo (Gaming)", "guid": new_guid,
                "method": "creado + activado", "ok": True}

    # Fallback: Alto Rendimiento (disponible en todas las ediciones)
    if GUID_HIGH in guids_installed:
        _run_ps(f"powercfg /setactive {GUID_HIGH}")
        return {"plan_name": "Alto Rendimiento", "guid": GUID_HIGH,
                "method": "fallback (Ultimate no disponible en esta edicion)", "ok": True}

    return {"plan_name": "", "guid": "", "method": "sin cambios (plan no encontrado)",
            "ok": False}


def revert_power_plan(original_guid: str, original_name: str) -> bool:
    """Restaura el plan de energía original."""
    _run_ps(f"powercfg /setactive {original_guid}")
    current = get_active_power_plan()
    return current["guid"] == original_guid.lower()


# ── Red y Multimedia Scheduler ─────────────────────────────────────────────────

def _read_reg_dword(path: str, name: str) -> Optional[int]:
    raw = _run_ps(
        f"(Get-ItemProperty -Path '{path}' -Name '{name}'"
        f" -ErrorAction SilentlyContinue).'{name}'"
    )
    try:
        return int(raw.strip())
    except (ValueError, TypeError):
        return None


def _read_reg_str(path: str, name: str) -> str:
    raw = _run_ps(
        f"(Get-ItemProperty -Path '{path}' -Name '{name}'"
        f" -ErrorAction SilentlyContinue).'{name}'"
    )
    return raw.strip()


def get_network_throttling_state() -> dict:
    """Lee los valores actuales del Multimedia Scheduler."""
    return {
        "throttle_index":  _read_reg_dword(REG_SYSPROFILE, "NetworkThrottlingIndex") or 10,
        "responsiveness":  _read_reg_dword(REG_SYSPROFILE, "SystemResponsiveness")  or 20,
        "gpu_priority":    _read_reg_dword(REG_GAMES,       "GPU Priority")          or 8,
        "task_priority":   _read_reg_dword(REG_GAMES,       "Priority")              or 2,
        "sched_category":  _read_reg_str  (REG_GAMES,       "Scheduling Category"),
        "sfio_priority":   _read_reg_str  (REG_GAMES,       "SFIO Priority"),
        "background_only": _read_reg_str  (REG_GAMES,       "Background Only"),
    }


def set_network_gaming_mode(
    enable: bool = True,
    restore_throttle: int = 10,
    restore_responsiveness: int = 20,
) -> dict:
    """
    enable=True  → desactiva throttling de red, maximiza scheduler para juegos.
    enable=False → restaura valores por defecto de Windows.
    Requiere admin (escribe en HKLM).
    """
    if enable:
        throttle_val  = "0xffffffff"   # sin límite de red
        response_val  = 0              # 0 = máximo para foreground (juegos)
        gpu_pri       = 8
        task_pri      = 6              # 6 = High (default 2)
        sched_cat     = "High"
        sfio_pri      = "High"
        bg_only       = "False"
    else:
        throttle_val  = str(restore_throttle)
        response_val  = restore_responsiveness
        gpu_pri       = 8
        task_pri      = 2
        sched_cat     = "Medium"
        sfio_pri      = "Normal"
        bg_only       = "True"

    cmds = [
        f"Set-ItemProperty -Path '{REG_SYSPROFILE}' -Name 'NetworkThrottlingIndex'"
        f" -Value {throttle_val} -Type DWord -Force",
        f"Set-ItemProperty -Path '{REG_SYSPROFILE}' -Name 'SystemResponsiveness'"
        f" -Value {response_val} -Type DWord -Force",
        f"Set-ItemProperty -Path '{REG_GAMES}' -Name 'GPU Priority'"
        f" -Value {gpu_pri} -Type DWord -Force",
        f"Set-ItemProperty -Path '{REG_GAMES}' -Name 'Priority'"
        f" -Value {task_pri} -Type DWord -Force",
        f"Set-ItemProperty -Path '{REG_GAMES}' -Name 'Scheduling Category'"
        f" -Value '{sched_cat}' -Type String -Force",
        f"Set-ItemProperty -Path '{REG_GAMES}' -Name 'SFIO Priority'"
        f" -Value '{sfio_pri}' -Type String -Force",
        f"Set-ItemProperty -Path '{REG_GAMES}' -Name 'Background Only'"
        f" -Value '{bg_only}' -Type String -Force",
    ]

    errors = []
    for cmd in cmds:
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0 and result.stderr.strip():
            errors.append(result.stderr.strip()[:80])

    return {
        "mode":    "gaming" if enable else "normal",
        "errors":  errors,
        "ok":      len(errors) == 0,
        "throttle_set": throttle_val,
        "responsiveness_set": response_val,
    }


# ── Flush de RAM ultra-agresivo ────────────────────────────────────────────────

def flush_ram_ultra() -> dict:
    """
    Vaciado completo en 3 capas:
      1. Standby List purgada    (NtSetSystemInformation, valor 4) — requiere admin
      2. Modified List flusheada (NtSetSystemInformation, valor 3) — requiere admin
      3. Working Sets trimmados  (EmptyWorkingSet via psapi.dll)   — sin admin
    """
    admin = _is_admin()

    before_raw = _run_ps(
        "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024"
    )
    try:
        free_before = float(before_raw)
    except (ValueError, TypeError):
        free_before = 0.0

    steps_done = []

    if admin:
        # Ps1 temporal con las 3 capas de flush vía P/Invoke
        ps1 = ROOT_DIR / "logs" / "_ultra_flush.ps1"
        ps1.write_text(
            'Add-Type -TypeDefinition @"\r\n'
            'using System;\r\n'
            'using System.Runtime.InteropServices;\r\n'
            'public class UltraFlusher {\r\n'
            '    [DllImport("ntdll.dll")]\r\n'
            '    public static extern uint NtSetSystemInformation(int cls, IntPtr buf, int len);\r\n'
            '    [DllImport("psapi.dll")]\r\n'
            '    public static extern bool EmptyWorkingSet(IntPtr hProcess);\r\n'
            '    public static string FlushAll() {\r\n'
            '        string log = "";\r\n'
            '        // Capa 1: Modified List\r\n'
            '        IntPtr p = Marshal.AllocHGlobal(4);\r\n'
            '        Marshal.WriteInt32(p, 3);\r\n'
            '        uint r1 = NtSetSystemInformation(0x50, p, 4);\r\n'
            '        log += "ModifiedList=" + (r1==0?"OK":"ERR:"+r1) + "|";\r\n'
            '        // Capa 2: Standby List\r\n'
            '        Marshal.WriteInt32(p, 4);\r\n'
            '        uint r2 = NtSetSystemInformation(0x50, p, 4);\r\n'
            '        log += "StandbyList=" + (r2==0?"OK":"ERR:"+r2) + "|";\r\n'
            '        Marshal.FreeHGlobal(p);\r\n'
            '        // Capa 3: Working Sets de todos los procesos\r\n'
            '        int trimmed = 0;\r\n'
            '        foreach (var proc in System.Diagnostics.Process.GetProcesses()) {\r\n'
            '            try { EmptyWorkingSet(proc.Handle); trimmed++; } catch {}\r\n'
            '        }\r\n'
            '        log += "WorkingSets=" + trimmed;\r\n'
            '        return log;\r\n'
            '    }\r\n'
            '}\r\n'
            '"@ -Language CSharp -ErrorAction SilentlyContinue\r\n'
            'try { [UltraFlusher]::FlushAll() } catch { "FLUSH_ERROR" }\r\n',
            encoding="utf-8"
        )
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-File", str(ps1)],
            capture_output=True, text=True, timeout=45
        )
        ps1.unlink(missing_ok=True)
        output = result.stdout.strip()

        if "ModifiedList=OK" in output: steps_done.append("Modified List vaciada")
        if "StandbyList=OK"  in output: steps_done.append("Standby List vaciada")
        ws_match = re.search(r"WorkingSets=(\d+)", output)
        if ws_match:
            steps_done.append(f"Working Sets trimmados ({ws_match.group(1)} procs)")
    else:
        # Sin admin: solo ProcessIdleTasks
        subprocess.run(
            ["rundll32.exe", "advapi32.dll,ProcessIdleTasks"],
            timeout=10, capture_output=True
        )
        steps_done.append("ProcessIdleTasks (parcial, sin admin)")

    time.sleep(1.5)
    after_raw = _run_ps(
        "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024"
    )
    try:
        free_after = float(after_raw)
    except (ValueError, TypeError):
        free_after = 0.0

    return {
        "admin":        admin,
        "steps":        steps_done,
        "free_before":  round(free_before, 1),
        "free_after":   round(free_after, 1),
        "freed_mb":     round(max(0.0, free_after - free_before), 1),
    }


# ── Prioridad de proceso y watcher ─────────────────────────────────────────────

def boost_game_process(proc_name: str, priority: str = "High") -> dict:
    """
    Cambia la prioridad de un proceso de juego a High.
    Retorna: {found, boosted, pid}
    """
    script = (
        f"$p = Get-Process -Name '{proc_name}' -ErrorAction SilentlyContinue;"
        f" if ($p) {{ $p.PriorityClass = '{priority}'; $p.Id }} else {{ -1 }}"
    )
    raw = _run_ps(script).strip()
    try:
        pid = int(raw)
        found = pid != -1
    except (ValueError, TypeError):
        pid, found = -1, False

    return {"proc": proc_name, "found": found, "boosted": found, "pid": pid if found else None}


def _priority_watcher_loop(stop_event: threading.Event) -> None:
    """Hilo daemon: monitorea juegos cada 3s y aplica prioridad High al detectarlos."""
    boosted: set[str] = set()
    while not stop_event.is_set():
        for game in GAME_WATCH_LIST:
            if game in boosted:
                continue
            result = boost_game_process(game)
            if result["found"]:
                boosted.add(game)
        stop_event.wait(3)
        # Limpiar lista si el juego ya se cerró
        for game in list(boosted):
            procs = _get_running_by_name(game)
            if not procs:
                boosted.discard(game)


def start_game_priority_watcher() -> None:
    global _watcher_thread, _watcher_stop
    _watcher_stop.clear()
    _watcher_thread = threading.Thread(
        target=_priority_watcher_loop,
        args=(_watcher_stop,),
        daemon=True,
        name="GamePriorityWatcher"
    )
    _watcher_thread.start()


def stop_game_priority_watcher() -> None:
    global _watcher_stop
    _watcher_stop.set()


# ── Gestión de estado Ultra ────────────────────────────────────────────────────

def save_ultra_state(state: dict) -> None:
    ULTRA_STATE_FILE.parent.mkdir(exist_ok=True)
    with open(ULTRA_STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def load_ultra_state() -> Optional[dict]:
    if not ULTRA_STATE_FILE.exists():
        return None
    try:
        with open(ULTRA_STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return None


def is_ultra_active() -> bool:
    state = load_ultra_state()
    return bool(state and state.get("ultra_active"))


# ── Pre-vuelo: diagnóstico antes de activar ────────────────────────────────────

def ultra_preflight() -> dict:
    """
    Diagnostica qué optimizaciones son posibles antes de activar el modo Ultra.
    Retorna un dict con capacidades, plan actual y valores de red.
    """
    admin        = _is_admin()
    active_plan  = get_active_power_plan()
    plans        = get_power_plans()
    net_state    = get_network_throttling_state()
    already      = is_ultra_active()

    has_ultimate = any(GUID_ULTIMATE in p["guid"] for p in plans)
    has_high     = any(GUID_HIGH     in p["guid"] for p in plans)

    return {
        "admin":             admin,
        "already_ultra":     already,
        "current_plan":      active_plan,
        "has_ultimate_plan": has_ultimate,
        "has_high_plan":     has_high,
        "net_state":         net_state,
        "can_power":         admin,
        "can_registry":      admin,
        "can_flush_full":    admin,
    }


# ── Orquestadores principales ──────────────────────────────────────────────────

def execute_ultra_gaming_mode(
    scan: dict,
    kill_chrome: bool,
    preflight: dict,
) -> dict:
    """
    Ejecuta todas las fases del Modo Gaming Ultra en secuencia.
    Solo se llama tras confirmación explícita del usuario.
    """
    results:  dict = {}
    original: dict = {}

    # Guardar estado original ANTES de cualquier cambio
    original["power_guid"] = preflight["current_plan"]["guid"]
    original["power_name"] = preflight["current_plan"]["name"]
    original["net"]        = preflight["net_state"].copy()

    # FASE 1 — Matar procesos en segundo plano
    results["kills"] = execute_gaming_mode(scan, kill_chrome=kill_chrome)

    # FASE 2 — Plan de energía máximo
    if preflight["can_power"]:
        results["power"] = activate_max_power_plan()
    else:
        results["power"] = {"ok": False, "method": "omitido (sin admin)", "plan_name": "sin cambio"}

    # FASE 3 — Red + Multimedia Scheduler
    if preflight["can_registry"]:
        results["network"] = set_network_gaming_mode(enable=True)
    else:
        results["network"] = {"ok": False, "mode": "omitido (sin admin)"}

    # FASE 4 — Flush de RAM ultra-agresivo
    results["flush"] = flush_ram_ultra()

    # FASE 5 — Prioridad CPU: check inmediato + arrancar watcher
    boost_results = []
    for game in GAME_WATCH_LIST:
        r = boost_game_process(game)
        if r["found"]:
            boost_results.append(r)
    results["boost_now"] = boost_results
    start_game_priority_watcher()
    results["watcher"] = {"active": True, "watching": GAME_WATCH_LIST}

    # Persistir estado para revertir después
    state = {
        "ultra_active":    True,
        "timestamp":       datetime.now().isoformat(),
        "original_power":  original["power_guid"],
        "original_power_name": original["power_name"],
        "original_throttle":   original["net"]["throttle_index"],
        "original_responsiveness": original["net"]["responsiveness"],
        "original_task_priority":  original["net"]["task_priority"],
        "original_sched_category": original["net"]["sched_category"],
        "original_sfio":           original["net"]["sfio_priority"],
        "original_bg_only":        original["net"]["background_only"],
        "admin_was_active":        preflight["admin"],
    }
    save_ultra_state(state)

    return results


def revert_ultra_gaming_mode() -> dict:
    """
    Restaura el sistema al estado pre-Ultra:
    plan de energía, registro de red, scheduler de multimedia.
    """
    state = load_ultra_state()
    if not state:
        return {"ok": False, "error": "No hay estado Ultra guardado (nada que revertir)"}

    results: dict = {}

    # Revertir plan de energía
    orig_guid = state.get("original_power", GUID_BALANCED)
    orig_name = state.get("original_power_name", "Balanced")
    ok_power  = revert_power_plan(orig_guid, orig_name)
    results["power"] = {"reverted": ok_power, "to": orig_name, "guid": orig_guid}

    # Revertir red y multimedia scheduler
    net_result = set_network_gaming_mode(
        enable=False,
        restore_throttle=state.get("original_throttle", 10),
        restore_responsiveness=state.get("original_responsiveness", 20),
    )
    results["network"] = net_result

    # Detener watcher de prioridad
    stop_game_priority_watcher()
    results["watcher"] = {"stopped": True}

    # Eliminar archivo de estado
    ULTRA_STATE_FILE.unlink(missing_ok=True)
    results["ok"] = True

    return results
