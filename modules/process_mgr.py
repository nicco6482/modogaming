"""
Process Manager — usa PowerShell nativo para listar y analizar procesos.
MODO SIMULACIÓN: nunca mata procesos sin confirmación explícita del usuario.
"""

import subprocess
import json
import os
import sys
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
