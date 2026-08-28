# web/api/routes/vpn.py
"""
WireGuard VPN management endpoints.
Generates per-user VPN peer configs for accessing CTF lab containers.
"""
import subprocess
import secrets
import base64
from fastapi import APIRouter, HTTPException, Depends
from web.api.dependencies import db
from web.api.config import logger
from web.api.routes.auth import require_roles

router = APIRouter(prefix="/api/vpn", tags=["vpn"])

# WireGuard server details
WG_SERVER_PUBLIC_KEY = None  # Loaded lazily
WG_SERVER_ENDPOINT = "auto"  # Will be resolved from server
WG_SUBNET = "10.13.38"       # Used for VPN peers
LAB_SUBNET = "10.13.37"      # Used for Docker containers
WG_INTERFACE = "wg0"
WG_CONFIG_DIR = "/config"  # Inside the wireguard container


def _get_wg_server_public_key() -> str:
    """Read the WireGuard server's public key from the running container."""
    global WG_SERVER_PUBLIC_KEY
    if WG_SERVER_PUBLIC_KEY:
        return WG_SERVER_PUBLIC_KEY
    try:
        # Use `wg show wg0 public-key` instead of reading the file, it's 100% reliable
        result = subprocess.run(
            ["docker", "exec", "wireguard", "wg", "show", "wg0", "public-key"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0 and result.stdout.strip():
            WG_SERVER_PUBLIC_KEY = result.stdout.strip()
            return WG_SERVER_PUBLIC_KEY
        else:
            logger.error(f"[VPN] Failed to get server pubkey. Exit code {result.returncode}. Stderr: {result.stderr}")
    except Exception as e:
        logger.warning(f"[VPN] Could not read WG server public key: {e}")
    raise HTTPException(status_code=503, detail="WireGuard server is not available")


def _get_server_endpoint() -> str:
    """Get the server's public IP/hostname for the VPN endpoint."""
    import os
    endpoint = os.environ.get("WG_ENDPOINT", "")
    if endpoint:
        return endpoint
    # Try to auto-detect
    try:
        import requests
        resp = requests.get("https://api.ipify.org", timeout=5)
        return resp.text.strip()
    except Exception:
        return "YOUR_SERVER_IP"


def _generate_keypair() -> tuple:
    """Generate a WireGuard keypair using the wireguard container."""
    try:
        # Generate private key
        priv_result = subprocess.run(
            ["docker", "exec", "wireguard", "wg", "genkey"],
            capture_output=True, text=True, timeout=10,
        )
        private_key = priv_result.stdout.strip()

        # Derive public key
        pub_result = subprocess.run(
            ["docker", "exec", "wireguard", "bash", "-c",
             f"echo '{private_key}' | wg pubkey"],
            capture_output=True, text=True, timeout=10,
        )
        public_key = pub_result.stdout.strip()

        return private_key, public_key
    except Exception as e:
        logger.error(f"[VPN] Keypair generation failed: {e}")
        raise HTTPException(status_code=500, detail="Failed to generate VPN keys")


def _next_available_ip() -> str:
    """Find the next available IP in the 10.13.37.0/24 subnet."""
    try:
        peers = db.list_active_vpn_peers()
        used_ips = {p["assigned_ip"] for p in peers}
        # .1 is the server, start from .2
        for i in range(2, 255):
            ip = f"{WG_SUBNET}.{i}"
            if ip not in used_ips:
                return ip
    except Exception:
        pass
    # Fallback: random in range
    return f"{WG_SUBNET}.{secrets.randbelow(252) + 2}"


def _add_peer_to_wireguard(public_key: str, assigned_ip: str):
    """Add a peer to the running WireGuard server."""
    try:
        result = subprocess.run(
            ["docker", "exec", "wireguard", "wg", "set", WG_INTERFACE,
             "peer", public_key,
             "allowed-ips", f"{assigned_ip}/32"],
            capture_output=True, text=True, timeout=10,
        )
        if result.returncode != 0:
            logger.error(f"[VPN] Failed to add peer: {result.stderr}")
            raise HTTPException(status_code=500, detail="Failed to add VPN peer")

        # Save config so it persists
        subprocess.run(
            ["docker", "exec", "wireguard", "bash", "-c",
             f"wg-quick save {WG_INTERFACE}"],
            capture_output=True, text=True, timeout=10,
        )
        
        # Enforce MASQUERADE permanently since wg-quick save deletes PostUp rules from the config file!
        subprocess.run(
            ["docker", "exec", "wireguard", "bash", "-c",
             "iptables -t nat -C POSTROUTING -o eth0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"],
            capture_output=True, text=True, timeout=10,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[VPN] Error adding peer: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def _remove_peer_from_wireguard(public_key: str):
    """Remove a peer from the running WireGuard server."""
    try:
        subprocess.run(
            ["docker", "exec", "wireguard", "wg", "set", WG_INTERFACE,
             "peer", public_key, "remove"],
            capture_output=True, text=True, timeout=10,
        )
        subprocess.run(
            ["docker", "exec", "wireguard", "bash", "-c",
             f"wg-quick save {WG_INTERFACE}"],
            capture_output=True, text=True, timeout=10,
        )
        
        # Re-enforce MASQUERADE
        subprocess.run(
            ["docker", "exec", "wireguard", "bash", "-c",
             "iptables -t nat -C POSTROUTING -o eth0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE"],
            capture_output=True, text=True, timeout=10,
        )
    except Exception as e:
        logger.warning(f"[VPN] Error removing peer: {e}")


@router.post("/{machine_id}/connect")
async def vpn_connect(machine_id: str, current_user: dict = Depends(require_roles("individual"))):
    """Generate a WireGuard peer config for the user to connect to this machine."""
    user_id = current_user.get("sub")

    # Check machine exists and has VPN enabled
    machine = db.get_generated_machine(machine_id)
    if not machine:
        raise HTTPException(status_code=404, detail="Machine not found")

    access_profile = machine.get("access_profile") or {}
    if not access_profile.get("vpn_enabled"):
        raise HTTPException(status_code=400, detail="VPN is not available for this machine")

    # Check if user already has an active peer for this machine
    existing = db.get_vpn_peer(user_id, machine_id)
    if existing and not existing.get("revoked_at"):
        return {
            "status": "already_connected",
            "config": existing["config_text"],
            "assigned_ip": existing["assigned_ip"],
        }

    # Generate keypair and assign IP
    server_pubkey = _get_wg_server_public_key()
    endpoint = _get_server_endpoint()
    private_key, public_key = _generate_keypair()
    assigned_ip = _next_available_ip()

    # Build the client config
    lab_vpn_ip = access_profile.get("vpn_ip", f"{LAB_SUBNET}.0/24")
    config_text = f"""[Interface]
PrivateKey = {private_key}
Address = {assigned_ip}/32
DNS = 1.1.1.1

[Peer]
PublicKey = {server_pubkey}
Endpoint = {endpoint}:51820
AllowedIPs = {WG_SUBNET}.0/24, {LAB_SUBNET}.0/24
PersistentKeepalive = 25
"""

    # Add peer to WireGuard server
    _add_peer_to_wireguard(public_key, assigned_ip)

    # Store in database
    db.create_vpn_peer({
        "user_id": user_id,
        "machine_id": machine_id,
        "public_key": public_key,
        "private_key": private_key,
        "assigned_ip": assigned_ip,
        "config_text": config_text,
    })

    logger.info(f"[VPN] Peer created for user {user_id} → {assigned_ip} (machine: {machine_id})")

    return {
        "status": "connected",
        "config": config_text,
        "assigned_ip": assigned_ip,
        "lab_ip": lab_vpn_ip,
    }


@router.delete("/{machine_id}/disconnect")
async def vpn_disconnect(machine_id: str, current_user: dict = Depends(require_roles("individual"))):
    """Revoke the user's VPN peer for this machine."""
    user_id = current_user.get("sub")
    peer = db.get_vpn_peer(user_id, machine_id)
    if not peer or peer.get("revoked_at"):
        raise HTTPException(status_code=404, detail="No active VPN connection found")

    _remove_peer_from_wireguard(peer["public_key"])
    db.revoke_vpn_peer(user_id, machine_id)

    logger.info(f"[VPN] Peer revoked for user {user_id} (machine: {machine_id})")
    return {"status": "disconnected"}


@router.get("/{machine_id}/status")
async def vpn_status(machine_id: str, current_user: dict = Depends(require_roles("individual"))):
    """Check if the user has an active VPN connection to this machine."""
    user_id = current_user.get("sub")
    peer = db.get_vpn_peer(user_id, machine_id)

    if peer and not peer.get("revoked_at"):
        return {
            "connected": True,
            "assigned_ip": peer["assigned_ip"],
            "config": peer["config_text"],
        }
    return {"connected": False}
