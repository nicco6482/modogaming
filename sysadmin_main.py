"""
SysAdmin Agent v1.0 — Orquestador CLI
Optimizador de rendimiento, liberador de espacio y monitor de seguridad.
FASE 1: Modo Simulación — reporta y sugiere, nunca actúa sin confirmación.
"""

import sys
import os
import json
import logging
from datetime import datetime
from pathlib import Path

# Asegurar que el paquete modules sea importable desde cualquier directorio
sys.path.insert(0, str(Path(__file__).resolve().parent))

from modules.process_mgr import (
    analyze_processes, print_report, simulate_kill, _load_whitelist,
    scan_gaming_candidates, simulate_gaming_mode,
    execute_gaming_mode, flush_standby_memory,
)
from modules.cleaner      import scan_temp_files, build_cleanup_report, print_cleanup_report, execute_cleanup
from modules.antivirus    import analyze_connections, scan_registry_persistence, print_security_report

# ── Logging ────────────────────────────────────────────────────────────────────
LOG_DIR = Path(__file__).resolve().parent / "logs"
LOG_DIR.mkdir(exist_ok=True)
logging.basicConfig(
    filename=LOG_DIR / f"session_{datetime.now():%Y%m%d_%H%M%S}.log",
    level=logging.INFO,
    format="%(asctime)s  %(levelname)s  %(message)s"
)

BANNER = r"""
+==============================================================+
|          SysAdmin Agent  v1.1  --  Modo Simulacion          |
|   Optimizador . Liberador de Espacio . Monitor de Seguridad  |
|                    ** Modo Gaming NUEVO **                    |
+==============================================================+
"""

MENU = """
  [1]  Analizar procesos de alto consumo
  [2]  Escanear archivos temporales / cache
  [3]  Analisis de seguridad (red + registro)
  [4]  Informe completo del sistema
  [5]  Limpiar archivos (requiere confirmacion)
  [6]  Modo Gaming -- Optimizar para Fortnite / GTA V          <<< NUEVO
  [0]  Salir
"""


def _ask_confirm(prompt: str) -> bool:
    """Pide confirmación S/N al usuario. Nunca procede si la respuesta no es 'S'."""
    ans = input(f"\n  {prompt} [S/N]: ").strip().upper()
    return ans == "S"


def _divider(title: str = "") -> None:
    line = "═" * 72
    if title:
        print(f"\n  {line}")
        print(f"  ▶  {title.upper()}")
        print(f"  {line}\n")
    else:
        print(f"\n  {line}\n")


# ── Opciones de menú ───────────────────────────────────────────────────────────

def run_process_analysis() -> None:
    _divider("Análisis de Procesos")
    logging.info("Iniciando análisis de procesos")

    report = analyze_processes()
    print_report(report)

    if not report["suggestions"]:
        return

    not_protected = [s for s in report["suggestions"] if not s["protected"]]
    if not_protected and _ask_confirm(
        f"Se encontraron {len(not_protected)} proceso(s) candidatos. "
        "¿Ver simulación de cierre individual?"
    ):
        whitelist = _load_whitelist()
        for s in not_protected:
            print(f"\n  Proceso: {s['name']}  PID: {s['pid']}  RAM: {s['ram_mb']} MB")
            simulate_kill(s["pid"], s["name"], whitelist)
            logging.info(f"[SIMULACIÓN] Kill sugerido para {s['name']} PID={s['pid']}")


def run_disk_scan() -> None:
    _divider("Escaneo de Disco / Temporales")
    logging.info("Iniciando escaneo de archivos temporales")

    print("  Escaneando... (puede tardar unos segundos)\n")
    candidates = scan_temp_files()
    report     = build_cleanup_report(candidates)
    print_cleanup_report(report)
    logging.info(
        f"Escaneo completado: {report['total_files']} archivos, "
        f"{report['total_size_mb']} MB potenciales"
    )


def run_security_scan() -> None:
    _divider("Análisis de Seguridad")
    logging.info("Iniciando análisis de seguridad")

    print("  Analizando conexiones de red...")
    conn_report = analyze_connections()

    print("  Analizando persistencia en el registro...")
    reg_entries = scan_registry_persistence()

    print_security_report(conn_report, reg_entries)
    logging.info(
        f"Seguridad: {len(conn_report['flagged'])} conexiones sospechosas, "
        f"{len([e for e in reg_entries if not e['trusted']])} entradas de registro de riesgo"
    )


def run_full_report() -> None:
    _divider("Informe Completo del Sistema")
    run_process_analysis()
    run_disk_scan()
    run_security_scan()
    _divider("Fin del Informe")
    logging.info("Informe completo generado")


def run_cleanup_with_confirm() -> None:
    _divider("Limpieza de Archivos")
    print("  Primero se ejecutará un escaneo...\n")
    candidates = scan_temp_files()
    report     = build_cleanup_report(candidates)
    print_cleanup_report(report)

    if not candidates:
        return

    print(
        f"\n  Se detectó X = {report['total_files']} archivos temporales,\n"
        f"  se sugiere moverlos a la Papelera para liberar "
        f"Z = {report['total_size_mb']} MB de espacio."
    )
    if _ask_confirm("¿Proceder con mover archivos a la Papelera de Reciclaje?"):
        logging.info(f"Usuario confirmó limpieza de {len(candidates)} archivos")
        result = execute_cleanup(candidates, dry_run=False)
        print(
            f"\n  ✓ Limpieza completada:\n"
            f"    Movidos a papelera : {result['moved']}\n"
            f"    Omitidos (proteg.) : {result['skipped']}\n"
            f"    Errores            : {result['failed']}\n"
            f"    Espacio liberado   : {result['freed_mb']} MB\n"
        )
        logging.info(f"Limpieza real: {result}")
    else:
        print("\n  Operación cancelada. Ningún archivo fue modificado.\n")
        logging.info("Usuario canceló la limpieza")


def run_gaming_mode() -> None:
    W   = 72
    SEP = "+" + "-" * W + "+"
    HDR = "+" + "=" * W + "+"

    def row(s):  print(f"| {s:<{W-1}}|")
    def hdr(s):  print(f"| {s.center(W-1)}|")
    def blank(): row("")

    logging.info("Iniciando Modo Gaming")
    print(); print(HDR)
    hdr("MODO GAMING  --  Optimizacion para Fortnite / GTA V")
    hdr("Escaneando procesos activos...")
    print(HDR); print()

    scan = scan_gaming_candidates()
    sim  = simulate_gaming_mode(scan)

    # ── Reporte de simulacion ──────────────────────────────────────────────
    print(HDR)
    hdr("[ SIMULACION ] -- Procesos que se cerraran")
    print(SEP)
    row(f"  {'Proceso':<38}  {'RAM MB':>7}  Prioridad")
    print(SEP)

    if not scan["targets"]:
        row("  No se encontraron procesos objetivo activos.")
    else:
        for t in sorted(scan["targets"], key=lambda x: x["ram_mb"], reverse=True):
            cnt_str = f"x{t['count']}" if t["count"] > 1 else "   "
            row(f"  {t['display']:<38}  {t['ram_mb']:>6.1f}  {cnt_str}  {t['priority']}")

    blank()

    if scan["chrome_count"] > 0:
        row(f"  [CHROME] {scan['chrome_count']} procesos detectados            "
            f"  {scan['chrome_ram']:>6.1f}  ALTA  (confirmacion separada)")

    print(SEP)
    row(f"  Procesos a cerrar  : {sim['proc_count']}")
    row(f"  RAM recuperable    : {sim['target_ram_mb']} MB (launchers + apps)")

    if sim["chrome_found"]:
        row(f"  RAM Chrome         : {sim['chrome_ram_mb']} MB (si confirmas cierre)")
        row(f"  TOTAL con Chrome   : {sim['total_ram_mb']} MB  ({sim['total_ram_gb']} GB)")
    else:
        row(f"  TOTAL estimado     : {sim['total_ram_mb']} MB  ({sim['total_ram_gb']} GB)")

    print(HDR)

    # ── Mensaje motivacional ───────────────────────────────────────────────
    ram_gb   = sim["total_ram_gb"]
    ram_show = sim["total_ram_mb"]
    print()
    print(f"  +----------------------------------------------------------+")
    print(f"  |  [Modo Gaming] Se liberaran ~{ram_show:.0f} MB ({ram_gb} GB) de RAM.   |")
    print(f"  |  Activar optimizacion para jugar?                        |")
    print(f"  +----------------------------------------------------------+")

    if not _ask_confirm(f"Proceder con el Modo Gaming? ({sim['proc_count']} procesos, ~{ram_show:.0f} MB)"):
        print("\n  Modo Gaming cancelado. Ningun proceso fue modificado.\n")
        logging.info("Usuario cancelo Modo Gaming")
        return

    # ── Confirmacion separada para Chrome ──────────────────────────────────
    kill_chrome = False
    if sim["chrome_found"]:
        print(
            f"\n  Chrome tiene {scan['chrome_count']} procesos activos "
            f"consumiendo {scan['chrome_ram']:.0f} MB."
        )
        kill_chrome = _ask_confirm(
            f"Cerrar Chrome para liberar {scan['chrome_ram']:.0f} MB adicionales?"
        )

    # ── Ejecucion real ─────────────────────────────────────────────────────
    print()
    print(HDR)
    hdr("EJECUTANDO MODO GAMING...")
    print(SEP)

    result = execute_gaming_mode(scan, kill_chrome=kill_chrome)
    logging.info(f"Modo Gaming ejecutado: {result}")

    for app in result["killed"]:
        row(f"  [OK]  Cerrado : {app}")
    for app in result["skipped"]:
        row(f"  [--]  Omitido (whitelist): {app}")
    for app in result["failed"]:
        row(f"  [!!]  Error   : {app}")

    blank()
    row(f"  RAM liberada por cierres : ~{result['freed_mb']:.1f} MB")
    print(SEP)

    # ── Flush de Standby Memory ────────────────────────────────────────────
    print()
    print(HDR)
    hdr("FLUSH DE STANDBY MEMORY")
    print(SEP)
    row("  Liberando memoria en espera de Windows...")
    print(SEP)

    flush = flush_standby_memory()
    logging.info(f"Standby flush: {flush}")

    row(f"  Metodo usado   : {flush['method']}")
    row(f"  Admin activo   : {'SI' if flush['admin'] else 'NO (flush parcial)'}")
    row(f"  RAM libre antes: {flush['free_before']:.1f} MB")
    row(f"  RAM libre ahora: {flush['free_after']:.1f} MB")
    freed_flush = flush["freed_mb"]
    row(f"  Ganancia       : +{freed_flush:.1f} MB liberados por flush")

    if not flush["admin"]:
        blank()
        row("  NOTA: Para flush completo de standby, ejecuta como Administrador.")
        row("  Clic derecho en el terminal -> 'Ejecutar como administrador'")

    print(HDR)

    # ── Resumen final ──────────────────────────────────────────────────────
    total_freed = result["freed_mb"] + freed_flush
    print()
    print(HDR)
    hdr("RESUMEN FINAL DEL MODO GAMING")
    print(SEP)
    row(f"  Procesos cerrados      : {len(result['killed'])}")
    row(f"  RAM liberada (cierres) : ~{result['freed_mb']:.1f} MB")
    row(f"  RAM liberada (flush)   : +{freed_flush:.1f} MB")
    row(f"  TOTAL RAM LIBERADA     : ~{total_freed:.1f} MB  ({total_freed/1024:.2f} GB)")
    blank()
    row("  El sistema esta listo para jugar.  A disfrutar!")
    print(HDR)
    print()


# ── CLI principal ──────────────────────────────────────────────────────────────

def main() -> None:
    print(BANNER)
    print(f"  Sesión iniciada: {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("  [MODO SIMULACIÓN ACTIVO — ninguna acción destructiva se ejecutará")
    print("   sin confirmación explícita del usuario]\n")

    options = {
        "1": run_process_analysis,
        "2": run_disk_scan,
        "3": run_security_scan,
        "4": run_full_report,
        "5": run_cleanup_with_confirm,
        "6": run_gaming_mode,
    }

    while True:
        print(MENU)
        choice = input("  Seleccione una opción: ").strip()

        if choice == "0":
            print("\n  Sesión finalizada. El sistema no fue modificado.\n")
            logging.info("Sesión cerrada por el usuario")
            break
        elif choice in options:
            try:
                options[choice]()
            except KeyboardInterrupt:
                print("\n\n  Operación interrumpida por el usuario.\n")
            except Exception as exc:
                print(f"\n  [ERROR] {exc}\n")
                logging.exception(f"Error en opción {choice}: {exc}")
        else:
            print("\n  Opción no válida. Intente de nuevo.\n")


if __name__ == "__main__":
    main()
