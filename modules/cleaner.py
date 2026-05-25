"""
Disk Cleaner — escanea carpetas de temporales y caché.
MODO SIMULACIÓN: mueve a Papelera de Reciclaje, nunca borra definitivamente.
Usa pywin32 (SHFileOperation) para operaciones de shell seguras.
"""

import os
import json
import ctypes
import subprocess
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional

ROOT_DIR      = Path(__file__).resolve().parents[1]
WHITELIST_PATH = ROOT_DIR / "config" / "whitelist.json"


# ── Helpers ────────────────────────────────────────────────────────────────────

def _load_config() -> dict:
    with open(WHITELIST_PATH, encoding="utf-8") as f:
        return json.load(f)


def _expand_env(path: str) -> Path:
    return Path(os.path.expandvars(path))


def _is_protected(path: Path, protected_roots: list[str]) -> bool:
    """Retorna True si el path cae dentro de una carpeta protegida."""
    try:
        resolved = path.resolve()
    except OSError:
        return True
    for root in protected_roots:
        try:
            resolved.relative_to(Path(root).resolve())
            return True
        except ValueError:
            continue
    return False


def _to_recycle_bin(file_path: Path) -> bool:
    """
    Mueve un archivo a la Papelera de Reciclaje usando la API de Windows Shell.
    Retorna True en caso de éxito.
    """
    try:
        from win32com.shell import shell, shellcon
        flags = (
            shellcon.FOF_ALLOWUNDO |      # permite deshacer (va a papelera)
            shellcon.FOF_NOCONFIRMATION | # no pedir confirmación extra del SO
            shellcon.FOF_SILENT           # sin diálogo de progreso de Windows
        )
        result = shell.SHFileOperation((
            0,
            shellcon.FO_DELETE,
            str(file_path),
            None,
            flags,
            None,
            None
        ))
        return result[0] == 0  # 0 = éxito
    except ImportError:
        # Fallback: renombrar a .deleted_by_sysadmin (no borra definitivo)
        try:
            fallback = file_path.with_suffix(".deleted_by_sysadmin")
            file_path.rename(fallback)
            return True
        except OSError:
            return False
    except Exception:
        return False


# ── Escaneo ────────────────────────────────────────────────────────────────────

def scan_temp_files(max_age_days: Optional[int] = None) -> list[dict]:
    """
    Escanea las carpetas seguras definidas en whitelist.json.
    Retorna lista de archivos candidatos a limpieza con tamaño y antigüedad.
    """
    config          = _load_config()
    safe_targets    = config["safe_cleanup_targets"]
    protected_roots = []
    for cat in config["protected_folders"].values():
        if isinstance(cat, list):
            protected_roots.extend(cat)

    age_limit   = max_age_days or safe_targets.get("max_file_age_days", 7)
    safe_exts   = {e.lower() for e in safe_targets.get("safe_extensions", [])}
    cutoff_date = datetime.now() - timedelta(days=age_limit)

    candidates: list[dict] = []
    scan_dirs = safe_targets["temp_folders"] + safe_targets["cache_folders"]

    for raw_path in scan_dirs:
        folder = _expand_env(raw_path)
        if not folder.exists():
            continue
        if _is_protected(folder, protected_roots):
            continue

        try:
            for item in folder.rglob("*"):
                if not item.is_file():
                    continue
                if _is_protected(item, protected_roots):
                    continue

                # Filtro por extensión
                if safe_exts and item.suffix.lower() not in safe_exts:
                    # Permitir igualmente si está en carpeta 100% temp
                    if "temp" not in str(folder).lower():
                        continue

                try:
                    stat      = item.stat()
                    mtime     = datetime.fromtimestamp(stat.st_mtime)
                    size_kb   = stat.st_size / 1024
                    if mtime > cutoff_date:
                        continue
                    candidates.append({
                        "path":       str(item),
                        "size_kb":    round(size_kb, 1),
                        "last_mod":   mtime.strftime("%Y-%m-%d %H:%M"),
                        "age_days":   (datetime.now() - mtime).days,
                        "extension":  item.suffix.lower() or "(sin ext)"
                    })
                except (PermissionError, OSError):
                    continue
        except (PermissionError, OSError):
            continue

    return sorted(candidates, key=lambda x: x["size_kb"], reverse=True)


def build_cleanup_report(candidates: list[dict]) -> dict:
    total_size_mb = sum(c["size_kb"] for c in candidates) / 1024
    return {
        "total_files":   len(candidates),
        "total_size_mb": round(total_size_mb, 2),
        "candidates":    candidates,
        "simulate":      True
    }


def print_cleanup_report(report: dict, top_n: int = 20) -> None:
    sep = "─" * 72
    print(f"\n{sep}")
    print("  REPORTE DE LIMPIEZA — MODO SIMULACIÓN")
    print(sep)
    print(f"  Archivos candidatos  : {report['total_files']}")
    print(f"  Espacio recuperable  : {report['total_size_mb']} MB\n")

    if not report["candidates"]:
        print("  ✓ No se encontraron archivos temporales elegibles.\n")
        return

    print(f"  Top {top_n} archivos más pesados:\n")
    for c in report["candidates"][:top_n]:
        print(f"    {c['size_kb']:>10.1f} KB  |  {c['age_days']:>3}d  |  {c['path']}")

    print(f"\n{sep}")
    print("  ACCIÓN SUGERIDA: mover estos archivos a la Papelera de Reciclaje.")
    print("  Ningún archivo ha sido eliminado (modo simulación activo).")
    print(sep + "\n")


def execute_cleanup(candidates: list[dict], dry_run: bool = True) -> dict:
    """
    Si dry_run=True (default): solo simula y reporta.
    Si dry_run=False: mueve a Papelera de Reciclaje con confirmación previa.
    REGLA: dry_run=False solo se activa si el usuario confirma en sysadmin_main.py.
    """
    moved, failed, skipped = 0, 0, 0
    freed_kb = 0.0

    if dry_run:
        print("\n  [SIMULACIÓN] Se moverían a la Papelera:")
        for c in candidates:
            print(f"    → {c['path']}  ({c['size_kb']} KB)")
        print(f"\n  Total simulado: {sum(c['size_kb'] for c in candidates)/1024:.2f} MB\n")
        return {"dry_run": True, "would_move": len(candidates)}

    # Modo real (solo alcanzable tras confirmación explícita del usuario)
    config         = _load_config()
    protected_roots = []
    for cat in config["protected_folders"].values():
        if isinstance(cat, list):
            protected_roots.extend(cat)

    for c in candidates:
        p = Path(c["path"])
        if _is_protected(p, protected_roots):
            skipped += 1
            continue
        if _to_recycle_bin(p):
            moved    += 1
            freed_kb += c["size_kb"]
        else:
            failed += 1

    return {
        "moved":    moved,
        "failed":   failed,
        "skipped":  skipped,
        "freed_mb": round(freed_kb / 1024, 2)
    }
