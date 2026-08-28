# CTFWithAI

CTFWithAI is a full-stack platform that uses AI to generate live, Dockerized cybersecurity CTF (Capture The Flag) challenges on demand. Users describe a vulnerability or paste a CVE writeup, and the system automatically builds, deploys, and validates a working vulnerable web application for them to hack.

## How It Works

A user opens the lab chat and describes a vulnerability (or pastes a CVE URL). The backend's AI layer scrapes and processes that context, then sends a generation request to the engine. The engine runs a multi-agent pipeline that researches, writes, containerizes, and validates a complete vulnerable app. Once done, the backend pulls the finished lab, starts it via Docker Compose, and the user gets a live target to exploit. After finding the flag, they submit it and earn points on the leaderboard.

## Repository Structure

```
ctfwithai/
  app/        Main API server, user management, lab lifecycle, React frontend
  engine/     AI generation engine, multi-agent pipeline, lab builder
```

### App (Backend API)

Built with Python/FastAPI and MySQL. Handles user auth (JWT + Google OAuth), campaigns, billing, leaderboard, and the full lifecycle of running labs. Contains a React frontend under `app/web/frontend/`. Connects to the engine over HTTP to request lab generation.

Key entry point: `app/start.py`

### Engine

Built with Python/FastAPI and LangGraph. Receives a vulnerability spec and runs a pipeline of six AI agents to produce a working Dockerized CTF lab.

Agent pipeline:

```
Researcher -> Architect -> Coder -> Critic -> DevOps -> Validator
```

- **Researcher** - picks the tech stack and checks exploit feasibility
- **Architect** - writes a detailed build plan and file structure
- **Coder** - writes all source files to the lab workspace
- **Critic** - static analysis, flag reachability check
- **DevOps** - builds and runs the Docker containers, verifies HTTP health
- **Validator** - acts as a pentester, actually exploits the lab and confirms the flag is reachable

Each agent can route back to an earlier stage on failure. The engine exposes a REST API that the backend polls for job status.

Key entry point: `engine/main.py`

## Prerequisites

Both services require:

- Python 3.11+
- Docker and Docker Compose
- An LLM provider: AWS Bedrock or Azure OpenAI (configure in `.env`)

The app additionally requires:

- MySQL 8+
- A [Resend](https://resend.com) API key for transactional email
- Optionally: Google OAuth2 credentials

The engine additionally requires:

- A [Tavily](https://tavily.com) API key for the Researcher agent's web search

## Setup (Local / Manual)

### 1. Clone the repository

```bash
git clone https://github.com/your-org/ctfwithai.git
cd ctfwithai
```

### 2. Set up the engine

```bash
cd engine
python3 -m venv env
source env/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env and fill in your LLM provider credentials
mkdir -p workspace
python main.py
# Listening on http://0.0.0.0:9001
```

### 3. Set up the app

Open a second terminal:

```bash
cd app
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env - fill in DB credentials, JWT_SECRET, FLAG_HMAC_KEY, LLM keys
```

Bootstrap MySQL (first time only):

```bash
chmod +x scripts/setup_mysql.sh
sudo bash scripts/setup_mysql.sh
```

Run migrations:

```bash
python migrate_enterprise.py
python migrate_rbac.py
```

Start the app:

```bash
python start.py
# API listening on http://127.0.0.1:8000
# Swagger docs at http://127.0.0.1:8000/api/docs
```

### 4. Frontend

The React frontend lives in `app/web/frontend/`. For local development:

```bash
cd app/web/frontend
npm install
npm start
```

For production, the frontend is deployed separately (e.g. Vercel). Set `FRONTEND_URL` in `app/.env` to match your deployment URL.

## Environment Variables

Copy `.env.example` to `.env` in each service directory and fill in values.

See `app/.env.example` and `engine/.env.example` for the full list with descriptions.

Important variables to set before first run:

| Variable | Service | Description |
|---|---|---|
| `DATABASE_URL` | app | MySQL connection string |
| `JWT_SECRET` | app | Random hex string for JWT signing |
| `FLAG_HMAC_KEY` | app | HMAC key for flags - do not change after first use |
| `CTF_ENGINE_URL` | app | URL of the running engine service |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | both | AWS Bedrock credentials (if using AWS) |
| `AZURE_API_KEY` | both | Azure OpenAI key (if using Azure) |
| `TAVILY_API_KEY` | engine | Web search for the Researcher agent |
| `RESEND_API_KEY` | app | Transactional email (registration OTP, password reset) |

## Ports

| Service | Port |
|---|---|
| App API | 8000 |
| Engine API | 9001 |
| Frontend | 3000 |
| Generated lab containers | 3001-3999 |

Make sure these ports are open in your firewall or security group.

## Docker Deployment (recommended for production)

The fastest way to run everything on a Linux server:

```bash
cp .env.example .env
cp app/.env.example app/.env
cp engine/.env.example engine/.env

# Edit all three .env files, then:
docker compose up -d --build
```

The root `.env` controls two things docker-compose needs at build time:

- `DB_PASSWORD` — MySQL root password shared between the MySQL container and the app
- `REACT_APP_API_URL` — the public URL the browser uses to reach the API (e.g. `http://YOUR_SERVER_IP:8000`). This is baked into the React build at image build time, so if you change it run `docker compose build frontend` to rebuild.

This starts four services: MySQL, engine, app API, and the React frontend (nginx on port 3000).

For a fully automated setup on a fresh Ubuntu/Debian server:

```bash
sudo bash deploy/setup.sh
```

The script installs Docker, creates `.env` files, and optionally starts the services.

## Manual Deployment (systemd)

For running without Docker, systemd service files are provided in `deploy/systemd/`. The `setup.sh` script can install these automatically.

## Health Dashboard

Check service status from the terminal:

```bash
# single snapshot
python scripts/health.py

# auto-refresh every 5 seconds
python scripts/health.py --watch

# custom interval
python scripts/health.py --watch 10
```

Requires `rich` and `requests` (`pip install rich requests`).

## Deployment Guide

For Nginx reverse proxy, SSL, and advanced configuration see `app/DEPLOYMENT.md`.
