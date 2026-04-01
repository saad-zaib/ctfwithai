# CTFWithAI - Autonomous CTF Engine

CTFWithAI is an autonomous agent that generates complete, playable Capture The Flag (CTF) security challenges on demand using a local LLM (Qwen3 30B via Ollama). 

You send it a vulnerability type and a flag, and it researches, builds, deploys, and optionally validates a Dockerized vulnerable web application without human intervention.

## Agent Architecture & Workflow

The architecture is built around a ReAct agent managed by an orchestrator. The orchestrator spins up an isolated Docker Sandbox and hands over the task to the agent.

```mermaid
flowchart TD
    User([User / API Request]) -->|vuln_type, flag, difficulty| Orch[Orchestrator]
    Orch -->|1. Start Sandbox| Sandbox[(Docker Sandbox)]
    Orch -->|2. Run Agent| Agent[ReAct Agent]
    
    subgraph Agent Loop
    Agent -->|Phase 1| Research[RESEARCH: Web Search or Skill Blueprints]
    Research -->|Phase 2| Build[BUILD: Write Code, Dockerfile, Configs]
    Build -->|Phase 3| Deploy[DEPLOY: Build Image, Run, Test App]
    Deploy -.->|Fix Errors?| Build
    end
    
    Agent -->|3. Validate| Validator[Lightweight Validator]
    Validator -.->|Exploit Fails| Agent
    Validator -->|Exploit Works| Reg[Register Lab]
    Reg -->|4. Return Lab URL| User
```

## Generation Phases

1. **RESEARCH:** The agent looks up the vulnerability techniques or uses predefined "Skill Blueprints" (e.g., `sqli_union.md`) for exact vulnerable code patterns to skip web searching.
2. **BUILD:** The agent writes the vulnerable application code (e.g., `server.js` or `app.py`), handles dependencies, and writes the `Dockerfile` and `docker-compose.yml`.
3. **DEPLOY:** The agent builds the Docker containers, runs them, maps the appropriate network ports, checks logs, and verifies that the HTTP endpoint is responding correctly.
4. **VALIDATE:** The lightweight validator then actively attempts to exploit the vulnerability and confirm the flag is reachable. On failure, it triggers a retry for the agent.

## Installation

1. **Clone the repository:**
   ```bash
   git clone <repo-url>
   cd ctf-engine
   ```

2. **Setup Python Environment:**
   ```bash
   python3 -m venv env
   source env/bin/activate
   pip install -r requirements.txt
   ```

3. **Install and Pull Ollama Model:**
   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ollama pull qwen3:30b-a3b
   ```

4. **Build the Base Sandbox Image (one-time):**
   ```bash
   docker build -t ctf-sandbox:latest -f containers/Dockerfile.ctf-sandbox .
   ```

5. **Configure Environment:**
   Copy `.env.example` to `.env` and configure settings (like port ranges and model parameters). Make sure to create the lab output directory as well.
   ```bash
   cp .env.example .env
   mkdir -p workspace
   ```

## Running the Engine

Start the main orchestrator FastAPI server:

```bash
source env/bin/activate
python main.py
```
The server will start on `http://0.0.0.0:9001`.

### Generating a Lab

Once the server is running, you can generate a lab synchronously (blocks until the lab is ready) by sending a request:

```bash
curl -X POST http://localhost:9001/generate/sync \
  -H "Content-Type: application/json" \
  -d '{
    "vuln_type": "sqli_union",
    "difficulty": "easy",
    "flag": "CTF{my_flag_here}"
  }'
```

Wait a few minutes for the generation and validation to finish, and you will receive a JSON response containing the target `app` URL to your fully deployed, automatically generated vulnerable application!
