# CTFWithAI

An AI-powered platform that generates live, Dockerized cybersecurity CTF labs on demand. Describe a vulnerability, and the system builds, deploys, and validates a working vulnerable app for you to hack.

## Structure

```
app/        API server, auth, billing, leaderboard, React frontend
engine/     Multi-agent pipeline that generates the CTF labs
```

## How It Works

1. User describes a vulnerability or pastes a CVE URL
2. Backend AI processes it and sends a spec to the engine
3. Engine runs: Researcher → Architect → Coder → Critic → DevOps → Validator
4. A Dockerized vulnerable app is deployed and ready to exploit
5. User submits the flag and earns points

## Quick Start (Docker)

```bash
# 1. Generate SSL cert
sudo bash deploy/ssl/generate-self-signed.sh

# 2. Copy and fill in credentials
cp .env.example .env
cp app/.env.example app/.env
cp engine/.env.example engine/.env

# 3. Start everything
docker compose up -d --build
```

App runs at `https://localhost`. API docs at port 8000 inside the container.

## Services

| Service  | Description                        | Port     |
|----------|------------------------------------|----------|
| frontend | React app + nginx reverse proxy    | 80, 443  |
| app      | FastAPI backend, MySQL             | internal |
| engine   | LLM agent pipeline                 | internal |
| mysql    | Database                           | internal |

## Environment Variables

See `app/.env.example` and `engine/.env.example` for the full list.

Key ones to set:

| Variable | Service | Description |
|---|---|---|
| `DB_PASSWORD` | root `.env` | MySQL password |
| `JWT_SECRET` | app | Random hex — generate with `python3 -c "import secrets; print(secrets.token_hex(32))"` |
| `FLAG_HMAC_KEY` | app | HMAC key for flags — do not change after first use |
| `USE_AWS` or `USE_AZURE` | both | Set one to `true` |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | both | AWS Bedrock credentials |
| `TAVILY_API_KEY` | engine | Web search for the Researcher agent |
| `RESEND_API_KEY` | app | Transactional email |

## Manual Setup (without Docker)

```bash
# Engine
cd engine && python3 -m venv env && source env/bin/activate
pip install -r requirements.txt && cp .env.example .env
python main.py

# App (separate terminal)
cd app && python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt && cp .env.example .env
sudo bash scripts/setup_mysql.sh
python migrate_enterprise.py && python migrate_rbac.py
python start.py
```

## Health Dashboard

```bash
python scripts/health.py          # snapshot
python scripts/health.py --watch  # auto-refresh
```

## Deployment

For production on a fresh Ubuntu/Debian server:

```bash
sudo bash deploy/setup.sh
```

For Nginx, SSL, and advanced config see `app/DEPLOYMENT.md`.
