# CTF Sandbox — Manual Build Guide

This documents how to manually build the `ctf-sandbox:latest` Docker image that
the engine uses for every lab generation run. The engine checks for this image on
startup; if it exists it starts instantly, if it does not it falls back to
`kalilinux/kali-rolling` and runs the full install (3-5 min, one-time only).

---

## Why a pre-built image

Every lab generation spawns a fresh `ctf_sandbox_<lab_id>` container. Without a
pre-built image the container would need to `apt-get install` + `pip install`
everything on every single run. The pre-built image freezes the environment once
and all subsequent runs start in seconds.

---

## Step 1 — Start a throwaway Kali container

```bash
docker run -d \
  --name ctf_sandbox_build \
  --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  kalilinux/kali-rolling \
  sleep infinity
```

Flags:
- `--network host` — container shares the host network stack (needed for lab builds inside the sandbox to bind ports)
- `-v /var/run/docker.sock` — Docker-in-Docker via socket mount (no privileged mode required)
- `sleep infinity` — keeps the container alive for exec commands

---

## Step 2 — Install system packages

```bash
docker exec ctf_sandbox_build bash -c "
  apt-get update -qq &&
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    docker.io python3-pip default-jdk nodejs npm
"
```

Kali already ships: `python3 curl wget netcat nmap git sqlmap nikto gobuster ffuf
hydra john hashcat gdb binutils openssl jq ruby nodejs php-cli mysql-client
sqlite3 file binwalk exiftool` — do NOT reinstall those.

---

## Step 3 — Install Python packages

```bash
docker exec ctf_sandbox_build bash -c "
  pip3 install -q --no-cache-dir \
    requests httpx aiohttp \
    pyjwt python-jose cryptography \
    pyyaml beautifulsoup4 lxml \
    sqlparse pymysql psycopg2-binary pymongo redis \
    msgpack cbor2 \
    pwntools impacket paramiko scapy \
    flask itsdangerous werkzeug \
    colorama rich
"
```

These cover every validator exploit pattern:
- `requests httpx aiohttp` — HTTP clients for exploit scripts
- `pyjwt python-jose cryptography` — JWT forgery, alg:none, weak-secret attacks
- `pyyaml beautifulsoup4 lxml` — YAML deserialization, HTML parsing
- `sqlparse pymysql psycopg2-binary pymongo redis` — database drivers for SQLi labs
- `msgpack cbor2` — binary deserialization formats
- `pwntools impacket paramiko scapy` — binary exploitation, network pivoting, SSH
- `flask itsdangerous werkzeug` — running mini Python apps inside the sandbox
- `colorama rich` — output formatting for exploit scripts

---

## Step 4 — Install npm globals

```bash
docker exec ctf_sandbox_build bash -c "
  npm install -g yarn jsonwebtoken node-serialize
"
```

---

## Step 5 — Install Docker Compose v2

```bash
docker exec ctf_sandbox_build bash -c "
  mkdir -p /usr/local/lib/docker/cli-plugins &&
  curl -fsSL https://github.com/docker/compose/releases/download/v2.29.2/docker-compose-linux-x86_64 \
    -o /usr/local/lib/docker/cli-plugins/docker-compose &&
  chmod +x /usr/local/lib/docker/cli-plugins/docker-compose &&
  ln -sf /usr/local/lib/docker/cli-plugins/docker-compose /usr/local/bin/docker-compose
"
```

This installs Compose v2 as both a Docker CLI plugin (`docker compose`) and a
standalone binary (`docker-compose`). The apt repo method is avoided because it
requires Docker's official GPG key which can fail in restricted environments.

---

## Step 6 — Install specialty tools

```bash
docker exec ctf_sandbox_build bash -c "
  mkdir -p /opt/tools &&

  # ysoserial — Java deserialization gadget chains
  curl -fsSL https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar \
    -o /opt/tools/ysoserial.jar &&

  # chisel — TCP tunnel for SSRF pivoting through internal networks
  curl -fsSL https://github.com/jpillora/chisel/releases/latest/download/chisel_linux_amd64.gz \
    | gunzip > /usr/local/bin/chisel &&
  chmod +x /usr/local/bin/chisel &&

  # pwndbg — GDB plugin for binary exploitation challenges
  git clone --depth 1 https://github.com/pwndbg/pwndbg /opt/pwndbg &&
  cd /opt/pwndbg && ./setup.sh
"
```

| Tool | Path | Purpose |
|------|------|---------|
| ysoserial | `/opt/tools/ysoserial.jar` | Java deserialization payloads (Commons Collections, Spring, etc.) |
| chisel | `/usr/local/bin/chisel` | TCP tunneling for SSRF through internal services |
| pwndbg | `/opt/pwndbg` | GDB enhancement for binary exploitation |

---

## Step 7 — Commit the image

```bash
docker commit ctf_sandbox_build ctf-sandbox:latest
```

This freezes the container state as the `ctf-sandbox:latest` image. All future
lab generation runs will use this image and skip Steps 2-6 entirely.

---

## Step 8 — Clean up the build container

```bash
docker rm -f ctf_sandbox_build
```

---

## Verification

```bash
# Confirm the image exists
docker images ctf-sandbox:latest

# Spot-check tools inside it
docker run --rm ctf-sandbox:latest bash -c "
  python3 -c 'import requests, jwt, yaml, pwntools; print(\"Python packages OK\")' &&
  docker-compose version &&
  java -jar /opt/tools/ysoserial.jar 2>&1 | head -1 &&
  chisel --version
"
```

---

## How the engine uses it

`sandbox.py` → `DockerSandbox._get_sandbox_image()` checks:

```bash
docker images -q ctf-sandbox:latest
```

- **Image exists** → starts container immediately from `ctf-sandbox:latest`
- **Image missing** → falls back to `kalilinux/kali-rolling`, runs `_install_tools()` (Steps 2-6 above), then commits as `ctf-sandbox:latest` automatically

The container is started with:
```bash
docker run -d \
  --name ctf_sandbox_<lab_id> \
  --network host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v <workspace>/<lab_id>:/workspace \
  -v <skills_dir>:/skills:ro \
  -w /workspace \
  ctf-sandbox:latest \
  sleep infinity
```

Each lab gets its own container. On cleanup (`DockerSandbox.cleanup()`) the
container is force-removed and the port is released back to the pool.

---

## Rebuilding the image

If you add new packages, rebuild from scratch:

```bash
docker rmi ctf-sandbox:latest
# Then restart the engine — it will rebuild automatically on the next lab run
# OR follow Steps 1-8 above manually to build it without a lab run
```
