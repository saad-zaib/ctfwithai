from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, Optional

from web.api.config import PROJECT_ROOT, logger


def resolve_machine_dir(raw_dir: str) -> Path:
    p = Path(raw_dir or "")
    if p.is_absolute():
        return p
    return (Path(PROJECT_ROOT) / p).resolve()


def destroy_machine_resources(machine_id: str, row: Dict[str, Any]) -> Dict[str, Any]:
    """
    Force-remove a machine from Docker + disk.
    This is best-effort and never raises.
    """
    machine_dir = resolve_machine_dir(row.get("machine_dir", ""))
    compose_file = machine_dir / "docker-compose.yml"
    compose_down_ok = False
    removed_dir = False
    errors: list[str] = []

    if machine_dir.exists() and compose_file.exists():
        try:
            result = subprocess.run(
                ["docker", "compose", "down", "-v", "--remove-orphans"],
                cwd=str(machine_dir),
                capture_output=True,
                text=True,
                timeout=90,
            )
            compose_down_ok = result.returncode == 0
            if result.returncode != 0 and result.stderr:
                errors.append(result.stderr.strip()[:500])
        except Exception as exc:
            errors.append(str(exc))

    if machine_dir.exists():
        try:
            shutil.rmtree(machine_dir, ignore_errors=True)
            removed_dir = not machine_dir.exists()
        except Exception as exc:
            errors.append(str(exc))

    if errors:
        logger.warning(f"[MACHINE] destroy warnings for {machine_id}: {' | '.join(errors)}")

    return {
        "machine_id": machine_id,
        "compose_down_ok": compose_down_ok,
        "removed_dir": removed_dir,
        "machine_dir": str(machine_dir),
        "errors": errors,
    }
