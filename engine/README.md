# Engine

The AI generation engine for CTFWithAI. Receives a vulnerability spec from the backend and runs a multi-agent LangGraph pipeline to produce a complete, Dockerized CTF lab challenge.

## Agent Pipeline

```
Researcher -> Architect -> Coder -> Critic -> DevOps -> Validator
```

Each agent can route back to an earlier stage on failure. Once the Validator confirms the flag is reachable, the lab is registered and the backend is notified.

Skills blueprints in `skills/` provide 30+ vulnerability templates (SQLi, XSS, SSRF, LFI, JWT attacks, path traversal, crypto challenges, and more) that guide the agents.

## Setup

```bash
python3 -m venv env
source env/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your LLM provider credentials
mkdir -p workspace
```

## Running

```bash
source env/bin/activate
python main.py
# Listening on http://0.0.0.0:9001
```

## Generating a Lab (Direct API)

```bash
curl -X POST http://localhost:9001/generate/sync \
  -H "Content-Type: application/json" \
  -d '{
    "vuln_type": "sqli_union",
    "difficulty": "easy",
    "flag": "CTF{test_flag}"
  }'
```

The response includes the URL of the running vulnerable app.

## Model Routing

Each agent uses a separately configurable model via `.env`:

```
MODEL_RESEARCHER
MODEL_ARCHITECT
MODEL_CODER
MODEL_CRITIC
MODEL_DEVOPS
MODEL_VALIDATOR
```

Supports AWS Bedrock and Azure OpenAI. Set `USE_AWS=true` or `USE_AZURE=true`.
