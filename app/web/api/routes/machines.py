# web/api/routes/machines.py
"""
Machine management endpoints — VulnForge edition.

Data source: MySQL generated_machines table (written by bridge.py).
Every completed VulnForge job is registered in MySQL by bridge.py, and
the Machines tab reads exclusively from there.

vfdb (SQLite) is no longer queried by this file — it remains a job queue
only. Docker control endpoints are completely unchanged.

Response shape is kept 100% compatible with the existing Machines.jsx so
NO frontend changes are required.
"""

import os
import time
from datetime import datetime, timezone
from threading import Lock
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from web.api.config import logger, PROJECT_ROOT
from web.api.dependencies import db   # MySQL DatabaseManager
from web.api.routes.auth import require_roles
from web.api.services.machine_lifecycle import (
    destroy_machine_resources,
    resolve_machine_dir,
)

router = APIRouter(prefix="/api/machines", tags=["machines"])

MACHINE_LIST_CACHE_TTL_SECONDS = 15
_machine_list_cache: dict[str, dict] = {}
_cache_lock = Lock()


# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _resolve_machine_dir(raw_dir: str) -> Path:
    return resolve_machine_dir(raw_dir)



def _enforce_machine_expiry(row: dict) -> bool:
    """Machines no longer auto-expire — always returns False."""
    return False


def _get_docker_client():
    """Return a Docker client or None if Docker is unavailable."""
    try:
        import docker
        client = docker.from_env()
        client.ping()
        return client
    except Exception:
        # Silently fail and use our robust subprocess fallback
        return None


def _build_search_terms(machine_id: str, job_id: str = None) -> list:
    """Build multiple search terms to match Docker container names.
    
    Machine IDs are stored as 'engine_lab_XXXX' but Docker Compose names
    containers as 'lab_XXXX-app-1' (strips the 'engine_' prefix).
    We try multiple variants to guarantee a match.
    """
    terms = [machine_id]  # e.g. engine_lab_b13aa284
    
    # Strip known prefixes: engine_ → lab_b13aa284
    for prefix in ("engine_", "engine"):
        if machine_id.startswith(prefix):
            terms.append(machine_id[len(prefix):])
    
    # The 8-char hex suffix alone: b13aa284
    parts = machine_id.split("_")
    if len(parts) >= 1 and len(parts[-1]) >= 6:
        terms.append(parts[-1])
    
    if job_id:
        terms.append(job_id)
    
    return terms


def _extract_ip_from_networks(networks: dict) -> str | None:
    if not networks:
        return None
    # 1. Prefer 10.13.37.*
    for _, net_info in networks.items():
        candidate_ip = net_info.get("IPAddress", "")
        if candidate_ip.startswith("10.13.37."):
            return candidate_ip

    # 2. Extract ANY non-empty IP address as fallback
    for _, net_info in networks.items():
        candidate_ip = net_info.get("IPAddress", "")
        if candidate_ip:
            return candidate_ip
    return None


def _list_container_candidates(client) -> list[dict]:
    """
    Build a one-pass container snapshot.

    This avoids expensive repeated Docker SDK scans for each machine.
    """
    candidates = []
    if client:
        try:
            for c in client.containers.list(all=True):
                name = c.name or ""
                lower_name = name.lower()
                # Skip sidecars
                if "terminal" in lower_name or "ttyd" in lower_name or "sshproxy" in lower_name:
                    continue

                labels = c.labels or {}
                project = labels.get("com.docker.compose.project", "")
                networks = c.attrs.get("NetworkSettings", {}).get("Networks", {})
                ip_addr = _extract_ip_from_networks(networks)
                candidates.append({
                    "container_id": c.id,
                    "container_name": name,
                    "status": c.status,
                    "ports": c.ports,
                    "wg_ip": ip_addr,
                    "search_blob": f"{name} {project}".lower(),
                })
            return candidates
        except Exception as e:
            logger.warning(f"SDK container snapshot failed: {e}")

    # Fallback: docker ps + docker inspect
    try:
        import subprocess, json
        result = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{json .}}"],
            capture_output=True, text=True
        )
        for line in result.stdout.strip().splitlines():
            c = json.loads(line)
            name = c.get("Names", "")
            lower_name = name.lower()
            if "terminal" in lower_name or "ttyd" in lower_name or "sshproxy" in lower_name:
                continue

            status = c.get("State", c.get("Status", "unknown")).lower()
            if " " in status:
                status = status.split()[0]

            container_id = c.get("ID", c.get("Id", ""))
            ip_addr = None
            try:
                inspect_raw = subprocess.run(
                    ["docker", "inspect", container_id],
                    capture_output=True, text=True
                )
                inspect_data = json.loads(inspect_raw.stdout)
                if inspect_data and isinstance(inspect_data, list):
                    networks = inspect_data[0].get("NetworkSettings", {}).get("Networks", {})
                    ip_addr = _extract_ip_from_networks(networks)
            except Exception as e:
                logger.warning(f"Docker inspect failed for {container_id}: {e}")

            labels = c.get("Labels", "")
            candidates.append({
                "container_id": container_id,
                "container_name": name,
                "status": status,
                "ports": c.get("Ports", ""),
                "wg_ip": ip_addr,
                "search_blob": f"{name} {labels}".lower(),
            })
    except Exception as e:
        logger.warning(f"Subprocess container snapshot failed: {e}")
    return candidates


def _find_container_in_candidates(
    candidates: list[dict],
    machine_id: str,
    job_id: str = None,
) -> dict | None:
    search_terms = [t.lower() for t in _build_search_terms(machine_id, job_id)]
    for c in candidates:
        blob = c.get("search_blob", "")
        if any(term in blob for term in search_terms):
            return {
                "container_id": c.get("container_id"),
                "container_name": c.get("container_name"),
                "status": c.get("status"),
                "ports": c.get("ports"),
                "wg_ip": c.get("wg_ip"),
            }
    return None


def _find_container(client, machine_id: str, job_id: str = None) -> dict | None:
    search_terms = _build_search_terms(machine_id, job_id)

    if client:
        try:
            for c in client.containers.list(all=True):
                name = c.name or ""
                # Skip the terminal and ssh proxy sidecar containers
                if "terminal" in name.lower() or "ttyd" in name.lower() or "sshproxy" in name.lower():
                    continue
                    
                labels = c.labels or {}
                project = labels.get("com.docker.compose.project", "")
                if any(term in name for term in search_terms) or any(term in project for term in search_terms):
                    networks = c.attrs.get("NetworkSettings", {}).get("Networks", {})
                    ip_addr = _extract_ip_from_networks(networks)
                    return {
                        "container_id":   c.id,
                        "container_name": c.name,
                        "status":         c.status,
                        "ports":          c.ports,
                        "wg_ip":          ip_addr,
                    }
        except Exception as e:
            logger.warning(f"SDK container lookup failed: {e}")

    # Fallback: use subprocess docker ps
    try:
        import subprocess, json
        result = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{json .}}"],
            capture_output=True, text=True
        )
        for line in result.stdout.strip().splitlines():
            c = json.loads(line)
            name = c.get("Names", "")
            
            # Skip the terminal and ssh proxy sidecar containers because they steal the ID but have no IP of their own
            if "terminal" in name.lower() or "ttyd" in name.lower() or "sshproxy" in name.lower():
                continue
                
            labels = c.get("Labels", "")
            if any(term in name for term in search_terms) or any(term in labels for term in search_terms):
                status = c.get("State", c.get("Status", "unknown")).lower()
                if " " in status:
                    status = status.split()[0]
                
                # Retrieve actual IP from wg_net
                ip_addr = None
                container_id = c.get("ID", c.get("Id", ""))
                try:
                    inspect_raw = subprocess.run(
                        ["docker", "inspect", container_id],
                        capture_output=True, text=True
                    )
                    
                    inspect_data = json.loads(inspect_raw.stdout)
                    if inspect_data and isinstance(inspect_data, list):
                        networks = inspect_data[0].get("NetworkSettings", {}).get("Networks", {})
                        ip_addr = _extract_ip_from_networks(networks)
                except Exception as e:
                    logger.error(f"Error parsing inspect: {e}")

                return {
                    "container_id":   container_id,
                    "container_name": name,
                    "status":         status,
                    "ports":          c.get("Ports", ""),
                    "wg_ip":          ip_addr,
                }
    except Exception as e:
        logger.warning(f"Subprocess container lookup failed: {e}")

    return None

def _mysql_row_to_machine(row: dict, container: dict | None) -> dict:
    machine_id = row["machine_id"]
    cve_id     = row["cve_id"]
    difficulty = row["difficulty"]
    port       = row["port"]
    access_url = row.get("access_url") or (f"http://{machine_id}.ctfwithai.com" if port else None)

    diff_map = {"easy": 1, "medium": 2, "hard": 4}
    diff_int = diff_map.get(str(difficulty).lower(), 2)

    # If the docker container is running locally, it's definitely running.
    # Otherwise fallback to the CTF engine DB status.
    if container and container.get("status") == "running":
        is_running = True
    else:
        is_running = True if (row.get("status") == "ready" and access_url) else False

    flag_obj = {
        "content":  row.get("flag_content", ""),
        "location": row.get("flag_location", "/flag.txt"),
    }

    # Access profile from AI
    access_profile = row.get("access_profile") or {}
    terminal_enabled = access_profile.get("terminal_enabled", False)
    vpn_enabled = access_profile.get("vpn_enabled", False)
    ssh_enabled = access_profile.get("ssh_enabled", False)

    terminal_url = None
    if terminal_enabled and is_running:
        terminal_port = access_profile.get("terminal_port")
        if terminal_port:
            aws_ip = os.getenv("AWS_PUBLIC_IP", "").strip()
            if aws_ip:
                terminal_url = f"http://{aws_ip}:{terminal_port}"
            else:
                terminal_url = f"http://terminal-{machine_id}.ctfwithai.com"
            
    # Resolve exact VPN IP vs subnet
    actual_vpn_ip = None
    if vpn_enabled:
        actual_vpn_ip = (container.get("wg_ip") if container else None) or access_profile.get("vpn_ip")

    return {
        "machine_id":    machine_id,
        "variant":       cve_id,
        "difficulty":    diff_int,
        "blueprint_id":  cve_id,
        "flag":          flag_obj,
        "directory":     row.get("machine_dir", ""),
        "campaign_id":   db.get_campaign_id_for_machine(machine_id),
        "campaign_name": None,
        "solved":        False,
        "attempts":      0,
        "points_earned": 0,
        "container":     container,
        "is_running":    is_running,
        "url":           access_url if is_running else None,
        # Access profile fields
        "access_profile":  access_profile,
        "terminal_url":    terminal_url,
        "vpn_available":   vpn_enabled,
        "ssh_enabled":     ssh_enabled,
        "ssh_user":        access_profile.get("ssh_user") if ssh_enabled else None,
        "ssh_password":    access_profile.get("ssh_password") if ssh_enabled else None,
        "vpn_ip":          actual_vpn_ip,
        "expires_at":      None,
        "expires_in_seconds": None,
        "is_expired":      False,
        "validation_passed": row.get("status") == "ready",
        "writeup_md":      row.get("writeup_md") or None,
    }


def _get_cached_machine_list(user_id: str):
    now = time.time()
    with _cache_lock:
        entry = _machine_list_cache.get(user_id)
        if not entry:
            return None
        if now - entry["ts"] > MACHINE_LIST_CACHE_TTL_SECONDS:
            _machine_list_cache.pop(user_id, None)
            return None
        return entry["data"]


def _set_cached_machine_list(user_id: str, machines: list[dict]) -> None:
    with _cache_lock:
        _machine_list_cache[user_id] = {"ts": time.time(), "data": machines}


def _invalidate_machine_caches(user_id: str | None = None) -> None:
    with _cache_lock:
        if user_id:
            _machine_list_cache.pop(user_id, None)
            return
        _machine_list_cache.clear()


# ══════════════════════════════════════════════════════════════════════════════
#  ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@router.get("")
async def list_machines(
    response: Response,
    refresh: bool = Query(False, description="Bypass short-lived server cache"),
    current_user: dict = Depends(require_roles("individual", "enterprise_staff")),
):
    try:
        user_id = current_user.get("sub") or current_user.get("user_id")
        if not refresh:
            cached = _get_cached_machine_list(user_id)
            if cached is not None:
                response.headers["Cache-Control"] = "private, max-age=10"
                response.headers["X-Cache"] = "HIT"
                return cached

        docker_client = _get_docker_client()
        rows = db.list_generated_machines(user_id=user_id)
        candidates = _list_container_candidates(docker_client)

        machines = []
        for row in rows:
            if _enforce_machine_expiry(row):
                continue
            container = _find_container_in_candidates(candidates, row["machine_id"], row.get("job_id"))
            machines.append(_mysql_row_to_machine(row, container))

        _set_cached_machine_list(user_id, machines)
        response.headers["Cache-Control"] = "private, max-age=10"
        response.headers["X-Cache"] = "MISS"
        logger.info(f"Returning {len(machines)} VulnForge machines")
        return machines

    except Exception as e:
        logger.error(f"Error listing machines: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Failed to list machines: {str(e)}")


@router.get("/{machine_id}")
async def get_machine(machine_id: str, current_user: dict = Depends(require_roles("individual", "enterprise_staff"))):
    try:
        row = db.get_generated_machine(machine_id)
        if not row:
            raise HTTPException(status_code=404, detail="Machine not found")
        if _enforce_machine_expiry(row):
            raise HTTPException(status_code=404, detail="Machine expired and was removed.")

        docker_client = _get_docker_client()
        container     = _find_container(docker_client, machine_id, row.get("job_id"))

        return _mysql_row_to_machine(row, container)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting machine {machine_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/{machine_id}")
async def delete_machine(machine_id: str, current_user: dict = Depends(require_roles("individual", "enterprise_staff"))):
    try:
        user_id = current_user.get("sub") or current_user.get("user_id")
        row = db.get_generated_machine(machine_id)
        if not row:
            raise HTTPException(status_code=404, detail="Machine not found")
        if _enforce_machine_expiry(row):
            raise HTTPException(status_code=404, detail="Machine expired and was removed.")
        if row.get("user_id") and row.get("user_id") != user_id:
            raise HTTPException(status_code=403, detail="You can only delete your own machine.")
        
        # 1. Prevent deletion if the machine is currently running
        docker_client = _get_docker_client()
        if docker_client:
            container_info = _find_container(docker_client, machine_id, row.get("job_id"))
            if container_info:
                status = container_info.get("status", "").lower()
                if status in ["running", "up"]:
                    raise HTTPException(status_code=400, detail="Machine is currently running. Please stop it before deleting.")

        # 2. Tear down all containers, sidecars, networks, and files
        destroy_machine_resources(machine_id, row)

        # 3. Hard delete the machine from the database
        db.hard_delete_generated_machine(machine_id)
        _invalidate_machine_caches(user_id)

        return {"success": True, "message": f"Machine {machine_id} completely deleted"}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting machine {machine_id}: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))



@router.get("/{machine_id}/stats")
async def get_machine_stats(machine_id: str):
    return {
        "machine_id":    machine_id,
        "solved":        False,
        "attempts":      0,
        "points_earned": 0,
        "solvers":       [],
    }


# ══════════════════════════════════════════════════════════════════════════════
#  DOCKER CONTROL
# ══════════════════════════════════════════════════════════════════════════════

def _container_action(container_id: str, action: str) -> dict:
    client = _get_docker_client()
    if not client:
        raise HTTPException(status_code=503, detail="Docker is not available")
    try:
        container = client.containers.get(container_id)
        getattr(container, action)()
        return {"success": True, "action": action, "container_id": container_id}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/{machine_id}/docker/start")
async def start_machine_container(machine_id: str):
    import subprocess
    row = db.get_generated_machine(machine_id)
    if not row:
        raise HTTPException(status_code=404, detail="Machine not found")
    if _enforce_machine_expiry(row):
        raise HTTPException(status_code=404, detail="Machine expired and was removed.")

    machine_dir = _resolve_machine_dir(row.get("machine_dir", ""))  # ← fixed (was xmachine_dir)
    compose_file = machine_dir / "docker-compose.yml"

    logger.info(f"Starting machine {machine_id} from dir: {machine_dir}")

    if not machine_dir.exists():
        raise HTTPException(status_code=404, detail=f"Machine directory not found: {machine_dir}")
    if not compose_file.exists():
        raise HTTPException(status_code=404, detail=f"docker-compose.yml not found in {machine_dir}")

    try:
        import yaml
        from core.labapp import _create_machine_nginx_config, _create_terminal_nginx_config
        with open(compose_file, "r") as f:
            d = yaml.safe_load(f)
        if 'services' in d and d['services']:
            # Main app
            main_svc = list(d['services'].keys())[0]
            svc_data = d['services'][main_svc]
            
            if 'ports' in svc_data and svc_data['ports']:
                mapped_port = int(svc_data['ports'][0].split(':')[0])
                _create_machine_nginx_config(machine_id, mapped_port)
            
            # Terminal sidecar
            ttyd_svc = f"terminal_{machine_id}"
            if ttyd_svc in d['services']:
                t_port_str = d['services'][ttyd_svc].get('ports', [''])[0].split(':')[0]
                if t_port_str:
                    _create_terminal_nginx_config(machine_id, int(t_port_str))

    except Exception as e:
        logger.warning(f"Could not regenerate nginx proxy for {machine_id}: {e}")

    try:
        result = subprocess.run(
            ["docker", "compose", "up", "-d"],
            cwd=str(machine_dir),
            capture_output=True, text=True, timeout=120
        )
    except Exception as e:
        logger.error(f"Failed to run docker compose in {machine_dir}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to execute docker compose: {str(e)}")

    if result.returncode != 0:
        logger.error(f"docker-compose up failed for {machine_id}: {result.stderr}")
        raise HTTPException(status_code=500, detail=result.stderr)

    _invalidate_machine_caches()
    return {"success": True, "action": "start", "machine_id": machine_id}


@router.post("/{machine_id}/docker/stop")
async def stop_machine_container(machine_id: str):
    import subprocess
    row = db.get_generated_machine(machine_id)
    if not row:
        raise HTTPException(status_code=404, detail="Machine not found")
    if _enforce_machine_expiry(row):
        raise HTTPException(status_code=404, detail="Machine expired and was removed.")

    machine_dir = _resolve_machine_dir(row.get("machine_dir", ""))
    
    if not machine_dir.exists():
        raise HTTPException(status_code=404, detail=f"Machine directory not found: {machine_dir}")

    try:
        result = subprocess.run(
            ["docker", "compose", "stop"],
            cwd=str(machine_dir),
            capture_output=True, text=True, timeout=60
        )
        if result.returncode != 0:
            raise HTTPException(status_code=500, detail=result.stderr)
    except Exception as e:
        logger.error(f"Failed to run docker compose stop in {machine_dir}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to execute docker compose: {str(e)}")

    _invalidate_machine_caches()
    return {"success": True, "action": "stop", "machine_id": machine_id}


@router.post("/{machine_id}/docker/restart")
async def restart_machine_container(machine_id: str):
    import subprocess
    row = db.get_generated_machine(machine_id)
    if not row:
        raise HTTPException(status_code=404, detail="Machine not found")
    if _enforce_machine_expiry(row):
        raise HTTPException(status_code=404, detail="Machine expired and was removed.")

    machine_dir = _resolve_machine_dir(row.get("machine_dir", ""))
    
    if not machine_dir.exists():
        raise HTTPException(status_code=404, detail=f"Machine directory not found: {machine_dir}")

    try:
        result = subprocess.run(
            ["docker", "compose", "restart"],
            cwd=str(machine_dir),
            capture_output=True, text=True, timeout=120
        )
        if result.returncode != 0:
            raise HTTPException(status_code=500, detail=result.stderr)
    except Exception as e:
        logger.error(f"Failed to run docker compose restart in {machine_dir}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to execute docker compose: {str(e)}")

    _invalidate_machine_caches()
    return {"success": True, "action": "restart", "machine_id": machine_id}


@router.get("/{machine_id}/docker/status")
async def get_machine_container_status(machine_id: str):
    machine = await get_machine(machine_id)
    container = machine.get("container")
    if not container:
        return {"machine_id": machine_id, "status": "no_container", "is_running": False}
    return {
        "machine_id":   machine_id,
        "container_id": container["container_id"],
        "status":       container["status"],
        "is_running":   container["status"] == "running",
    }


@router.get("/{machine_id}/docker/logs")
async def get_machine_container_logs(machine_id: str, tail: int = 100):
    machine = await get_machine(machine_id)
    cid = (machine.get("container") or {}).get("container_id")
    if not cid:
        raise HTTPException(status_code=404, detail="No container found for this machine")

    client = _get_docker_client()
    if not client:
        raise HTTPException(status_code=503, detail="Docker is not available")
    try:
        container = client.containers.get(cid)
        logs = container.logs(tail=tail).decode("utf-8", errors="replace")
        return {"container_id": cid, "logs": logs}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
