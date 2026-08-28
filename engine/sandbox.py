"""
sandbox.py — Docker sandbox for CTF lab generation.

Manages an isolated Docker container where the LLM-driven agent
executes bash commands, writes files, and builds/deploys Docker labs.

Improvements over original:
- Pre-built image support (skips apt-get install if image exists)
- Dynamic skills path detection (no hardcoded paths)
- Proper orphan container cleanup
- Better error handling and logging
"""

import subprocess
import logging
import uuid
import os
import socket
import shutil
from pathlib import Path

from config import WORKSPACE_DIR, LAB_PORT_RANGE_START, LAB_PORT_RANGE_END

logger = logging.getLogger(__name__)

# Pre-built sandbox image name. Build once, reuse across runs.
SANDBOX_IMAGE = "ctf-sandbox:latest"

# Skills directory auto-detection
SKILLS_DIR = Path(__file__).parent / "skills"

# Track allocated ports across instances
_allocated_ports: set[int] = set()


def check_docker_access() -> tuple[bool, str]:
    """
    Quick preflight to verify Docker daemon access from this process.
    """
    try:
        res = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=12,
        )
        if res.returncode == 0:
            return True, "Docker daemon reachable."
        err = (res.stderr or res.stdout or "").strip()
        return False, err or "Docker info failed."
    except Exception as e:
        return False, str(e)


class DockerSandbox:
    """
    Manages an isolated Docker container for CTF lab building.
    Provides Docker-in-Docker (DinD) via socket mounting.
    Each sandbox gets a unique port to avoid conflicts.
    """

    def __init__(self, workspace_root: str = None):
        if not workspace_root:
            workspace_root = WORKSPACE_DIR

        self.workspace_root = Path(workspace_root)
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        # container_name is set deterministically in start() based on lab_id
        # so stale containers from crashed runs are killed on re-entry
        self.container_name = None
        self.host_workspace_dir = None
        self.is_running = False
        self.assigned_port = self._allocate_port()  # Dynamic port

    @staticmethod
    def _allocate_port() -> int:
        """
        Find the first available port in the configured range.
        Checks OS socket bind test, internal tracker, and actively running Docker containers.
        """
        import re
        active_docker_ports = set()
        try:
            res = subprocess.run(
                ["docker", "ps", "--format", "{{.Ports}}"], 
                capture_output=True, text=True
            )
            if res.returncode == 0:
                # Matches ":3000->" to extract host ports bound by docker-proxy
                matches = re.findall(r':(\d+)->', res.stdout)
                for port_str in matches:
                    active_docker_ports.add(int(port_str))
        except Exception as e:
            logger.warning(f"Could not parse docker ports: {e}")

        for port in range(LAB_PORT_RANGE_START, LAB_PORT_RANGE_END + 1):
            if port in _allocated_ports or port in active_docker_ports:
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind(('0.0.0.0', port))
                    _allocated_ports.add(port)
                    logger.info(f"Allocated port {port} for new lab (verified via docker)")
                    return port
            except OSError:
                continue

        raise RuntimeError(
            f"No available ports in range {LAB_PORT_RANGE_START}-{LAB_PORT_RANGE_END}. "
            f"Stop some running labs or increase LAB_PORT_RANGE_END."
        )

    def start(self, lab_id: str):
        """Spin up the sandbox container."""
        # Deterministic name based on lab_id: stale containers from crashes are
        # forcibly removed before the new one starts, preventing port/name conflicts.
        self.container_name = f"ctf_sandbox_{lab_id}"
        self.host_workspace_dir = self.workspace_root / lab_id

        # Clean up if exists from previous run
        if self.host_workspace_dir.exists():
            shutil.rmtree(self.host_workspace_dir, ignore_errors=True)
        self.host_workspace_dir.mkdir(parents=True, exist_ok=True)

        # Kill any existing sandbox with the same name (crashed / orphaned run)
        subprocess.run(
            ["docker", "rm", "-f", self.container_name],
            capture_output=True, text=True,
        )

        logger.info(f"🚀 Starting Sandbox: {self.container_name}")

        # Check if pre-built image exists
        image = self._get_sandbox_image()

        # Build run command
        run_cmd = [
            "docker", "run", "-d",
            "--name", self.container_name,
            "--network", "host",
            "-v", "/var/run/docker.sock:/var/run/docker.sock",
            "-v", f"{self.host_workspace_dir.absolute()}:/workspace",
        ]

        # Mount skills if dir exists
        if SKILLS_DIR.exists():
            run_cmd.extend(["-v", f"{SKILLS_DIR.absolute()}:/skills:ro"])

        run_cmd.extend(["-w", "/workspace", image, "sleep", "infinity"])

        res = subprocess.run(run_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to start sandbox: {res.stderr}")

        self.is_running = True

        # Install tools if using base Kali image (skip if pre-built ctf-sandbox:latest)
        if image == "kalilinux/kali-rolling":
            self._install_tools()

        logger.info("✅ Sandbox Ready!")

    def _get_sandbox_image(self) -> str:
        """Use pre-built image if available, otherwise fall back to kalilinux/kali-rolling."""
        res = subprocess.run(
            ["docker", "images", "-q", SANDBOX_IMAGE],
            capture_output=True, text=True,
        )
        if res.stdout.strip():
            logger.info(f"Using pre-built sandbox image: {SANDBOX_IMAGE}")
            return SANDBOX_IMAGE
        logger.info("Pre-built image not found, using kalilinux/kali-rolling (first-time setup, one-time only)")
        return "kalilinux/kali-rolling"

    def _install_tools(self):
        """Install tools on top of Kali — only what Kali doesn't ship by default.

        Kali already has: python3, curl, wget, netcat, nmap, git, sqlmap, nikto,
        gobuster, ffuf, hydra, john, hashcat, gdb, binutils, openssl, jq, ruby,
        nodejs, php-cli, mysql-client, sqlite3, file, binwalk, exiftool, etc.

        We only need to add: docker.io, pip packages, docker-compose v2, and
        a handful of manual binaries. Result is committed as ctf-sandbox:latest
        so this entire block runs exactly once.
        """
        logger.info("📦 Installing additional tools on Kali (one-time setup, ~3-5 min)...")
        setup_cmd = (
            "apt-get update -qq && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
            "docker.io python3-pip default-jdk nodejs npm 2>&1 | tail -5 && "

            # All Python packages the validator needs — no runtime installs required
            "pip3 install -q --no-cache-dir "
            "requests httpx aiohttp "
            "pyjwt python-jose cryptography "
            "pyyaml beautifulsoup4 lxml "
            "sqlparse pymysql psycopg2-binary pymongo redis "
            "msgpack cbor2 "
            "pwntools impacket paramiko scapy "
            "flask itsdangerous werkzeug "
            "colorama rich "
            "2>&1 | tail -3 && "

            # npm globals
            "npm install -g yarn jsonwebtoken node-serialize 2>&1 | tail -3 && "

            # Docker Compose v2 — binary install, works without Docker's official apt repo
            "mkdir -p /usr/local/lib/docker/cli-plugins && "
            "curl -fsSL https://github.com/docker/compose/releases/download/v2.29.2/"
            "docker-compose-linux-x86_64 -o /usr/local/lib/docker/cli-plugins/docker-compose && "
            "chmod +x /usr/local/lib/docker/cli-plugins/docker-compose && "
            "ln -sf /usr/local/lib/docker/cli-plugins/docker-compose /usr/local/bin/docker-compose && "

            # ysoserial — Java deserialization payloads
            "mkdir -p /opt/tools && "
            "curl -fsSL https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar "
            "-o /opt/tools/ysoserial.jar && "

            # chisel — TCP tunneling for SSRF pivoting
            "curl -fsSL https://github.com/jpillora/chisel/releases/latest/download/chisel_linux_amd64.gz "
            "| gunzip > /usr/local/bin/chisel && chmod +x /usr/local/bin/chisel && "

            # pwndbg — GDB enhancement for binary exploitation
            "git clone --depth 1 https://github.com/pwndbg/pwndbg /opt/pwndbg 2>&1 | tail -3 && "
            "cd /opt/pwndbg && ./setup.sh 2>&1 | tail -5"
        )
        result = self.execute_bash(setup_cmd, timeout=600)
        if result.startswith("Error:"):
            logger.warning(f"Setup may have failed: {result[:200]}")
        else:
            logger.info(f"💾 Saving sandbox image as {SANDBOX_IMAGE} — future runs will start instantly...")
            subprocess.run(["docker", "commit", self.container_name, SANDBOX_IMAGE], capture_output=True)

    def _unpause_if_needed(self) -> bool:
        """Unpause the sandbox container if Docker Desktop paused it (Resource Saver).
        Returns True if the container was unpaused, False if it was already running."""
        res = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Paused}}", self.container_name],
            capture_output=True, text=True,
        )
        if res.stdout.strip() == "true":
            logger.warning(f"Sandbox {self.container_name} was paused (Docker Desktop Resource Saver) — unpausing...")
            subprocess.run(["docker", "unpause", self.container_name], capture_output=True)
            return True
        return False

    def execute_bash(self, command: str, timeout: int = 120) -> str:
        """Run a bash command inside the sandbox container."""
        if not self.is_running:
            return "Error: Sandbox is not running."

        exec_cmd = [
            "docker", "exec", self.container_name,
            "bash", "-c", command,
        ]

        try:
            res = subprocess.run(
                exec_cmd, capture_output=True, text=True, timeout=timeout,
            )

            # Docker Desktop Resource Saver can pause idle containers — detect and retry once
            if res.returncode != 0 and "is paused" in (res.stderr or ""):
                self._unpause_if_needed()
                res = subprocess.run(
                    exec_cmd, capture_output=True, text=True, timeout=timeout,
                )

            output = ""
            if res.stdout:
                output += res.stdout
            if res.stderr:
                if output:
                    output += "\n--- STDERR ---\n"
                output += res.stderr

            if not output.strip():
                output = "Command executed successfully with no output."

            # Truncate extremely long outputs
            if len(output) > 15000:
                output = output[:5000] + "\n...[TRUNCATED]...\n" + output[-5000:]

            return output

        except subprocess.TimeoutExpired:
            return f"Error: Command timed out after {timeout} seconds."
        except Exception as e:
            return f"Error executing command: {str(e)}"

    def cleanup(self):
        """Kill and remove the sandbox container. Release the port."""
        if self.container_name and (self.is_running or True):
            logger.info(f"🧹 Destroying Sandbox: {self.container_name}")
            subprocess.run(
                ["docker", "rm", "-f", self.container_name],
                capture_output=True,
            )
            self.is_running = False
            _allocated_ports.discard(self.assigned_port)
