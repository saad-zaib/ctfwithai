# Backend

The main API server for CTFWithAI. Built with Python/FastAPI and MySQL. Handles user authentication, campaigns, billing, leaderboard, and the full lifecycle of Dockerized CTF lab machines. Connects to the engine service to request lab generation.

## Components

- `web/api/` - FastAPI application and all route handlers
- `web/database/` - SQLAlchemy ORM models and Alembic migrations
- `core/labapp.py` - AI orchestrator that processes CVE/writeup input, builds a lab spec, and sends it to the engine
- `web/frontend/` - React frontend
- `recommendation_engine/` - ML-based lab recommendation (NCF model)

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your credentials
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

## Running

```bash
source venv/bin/activate
python start.py
```

API available at `http://localhost:8000`
Swagger docs at `http://localhost:8000/api/docs`

## Production Deployment

See `DEPLOYMENT.md` for the full guide covering Nginx, SSL, and running as a systemd service.
