# CTF Engine — Problem Analysis & Implementation Plan

## 1. Engine Architecture Overview

The CTF Engine is an automated lab generation system called **VulnForge**. Given a vulnerability specification (e.g., `{vuln_type: "sqli", difficulty: "medium"}`), it autonomously builds, deploys, and validates a working CTF challenge with a real Docker-hosted vulnerable web app.

### Pipeline Flow

```
POST /generate
     │
     ▼
Orchestrator
     │
     ▼
DockerSandbox.start()          ← Ubuntu 22.04 container, mounts /workspace
     │
     ▼
LangGraph StateGraph Pipeline:

  researcher_ai  →  architect_ai  →  coder_ai  →  critic_ai
                         ↑               ↑              │
                         │               └──────────────┘ (feedback loop)
                         │
                    devops_ai  →  validator_ai
                         ↑              │
                         │    FAIL      ▼
                         └─────── architect_ai (retry, max 2 attempts)
                                        │
                                   PASS ▼
                                    DONE / register lab
```

### Agents and Their Roles

| Agent | Model | Purpose |
|-------|-------|---------|
| `researcher_ai` | GPT-5.3-codex | Web searches to gather vulnerability-specific context (CVEs, exploit techniques) |
| `architect_ai` | GPT-5.3-codex | Produces a `BuildPlan` JSON: file structure, vulnerability sink design, exploit chain, flag location |
| `coder_ai` | GPT-5.3-codex | Writes/patches all lab source files (app code, Dockerfile, docker-compose.yml) |
| `critic_ai` | GPT-5.3-codex | Static pre-deploy review: checks that the vulnerability sink exists, flag is reachable, no obvious build errors |
| `devops_ai` | GPT-5.3-codex | `docker build` → `docker compose up` → `wait_for_service` → `http_request` to prove the service is live |
| `validator_ai` | GPT-5.3-codex | White-box pentester: reads source, traces data flow, exploits the vulnerability, retrieves the flag via live HTTP |

### Key Infrastructure

- **`DockerSandbox`** (`sandbox.py`): Runs a persistent Ubuntu 22.04 container (`ctf_sandbox_{lab_id}`). All agent `run_bash` calls execute inside it. Mounts `/workspace/{lab_id}` and the Docker socket for Docker-in-Docker builds.
- **`ToolAgentRunner`** (`agents/runtime.py`): Drives each agent's tool-use loop (tool call → execute → result → next call). Respects `max_iterations`.
- **`TOOL_REGISTRY`** (`tools/__init__.py`): Central dict of all available tools — filesystem, docker, network, bash, analysis, memory/search.
- **`_workspace_fingerprint`** + `coder_made_changes`: Detects when coder reports changes but files are identical (zero-change loop prevention).
- **`found_flag` check** (`agents/validator.py`): PASS is only accepted if the exact flag string appeared in the output of `run_bash` or `http_request` tool calls — reading it in source code doesn't count.

### Config Defaults (`.env` + `config.py`)

```
VALIDATOR_MAX_ITERATIONS=30
MAX_GENERATION_RETRIES=3
VALIDATION_MAX_ATTEMPTS=2
CODER_MAX_ITERATIONS=20
DEVOPS_MAX_ITERATIONS=12
LLM_MODEL=azure/gpt-5.3-codex
```

---

## 2. Problems Identified (Cumulative)

### Problem A — Sandbox Install Timeout (ACTIVE, UNFIXED)

**File**: `sandbox.py:_install_tools()`
**Symptom**: Every run logs `Setup may have failed: Error: Command timed out after 180 seconds` — the sandbox always starts from raw `ubuntu:22.04`.
**Root cause**: The `_install_tools()` command chain installs `apt-get` packages + pip packages + docker-compose in a single 180s timeout. With the pip packages added (requests, pyjwt, cryptography, pyyaml, bs4, lxml, aiohttp, httpx, sqlparse, pymysql, msgpack, cbor2), the chain exceeds 180s consistently on cold Docker pulls.
**Effect**: `python3` is unavailable in the sandbox (`command not found`). Validator `run_bash` python3 scripts all fail. The `ctf-sandbox:latest` pre-built image (which would eliminate this on subsequent runs) is never committed because the setup command times out before reaching the `docker commit` step.
**Fix needed**: Either increase timeout to 300-360s, or manually build and commit `ctf-sandbox:latest` once:
```bash
docker run -d --name ctf_prebuild ubuntu:22.04 sleep infinity
docker exec ctf_prebuild bash -c "<the full apt+pip+compose chain>"
docker commit ctf_prebuild ctf-sandbox:latest
docker rm -f ctf_prebuild
```

---

### Problem B — `http_request` gzip-blind (ACTIVE, ROOT CAUSE OF VALIDATOR FAILURES)

**File**: `tools/network.py:http_request()` line ~135
**Symptom**: Validator sends correct SQLi/exploit payloads, receives HTTP 200, but `Body:` section is empty or garbled. Cannot distinguish a successful exploit from a failed one.
**Root cause**: The `requests` library's `.text` property normally auto-decompresses gzip, but only when the `Content-Encoding` header is recognized and the response stream is intact. When responses come from Apache/PHP with `Content-Encoding: gzip` AND `Vary: Accept-Encoding`, and the tool truncates to `response.text[:1500]` before decompression is complete, or the encoding header confuses the HTML stripper, the body comes out empty.
**Observed in**: Both validator attempts for lab_9c60d80f (SQLi lab). All HTTP 200s from `lab_9c60d80f_web` (Apache/PHP) returned empty bodies.
**Fix needed** (surgical, 3 lines in `tools/network.py`):
```python
# After: response = session.request(**kwargs)
# Replace: body = response.text[:1500]
# With:
response.encoding = response.apparent_encoding or 'utf-8'
body = response.text[:3000]   # larger window since gzip content is denser
```
Also add `Accept-Encoding: identity` to default headers in kwargs so Apache doesn't gzip in the first place:
```python
if "Accept-Encoding" not in headers:
    headers["Accept-Encoding"] = "identity"
```

---

### Problem C — Feedback Poisoning Cascade (PARTIALLY FIXED)

**Files**: `agents/architect.py`, `agents/coder.py`, `agents/validator.py`
**Symptom**: Validator declares FAIL with fix suggestions → architect reads the fix report → coder implements "fix" → vulnerability or flag-read code is deleted.
**Three observed patterns**:
1. Validator suggested "option (a): change to non-vulnerable baseline" → architect chose it → coder added `/api/challenge-info` returning `{"vuln_type":"none"}`. **Fixed** by `_sanitize_fix_report()` + ABSOLUTE RULES in architect prompt.
2. Coder deleted `readFileSync('/flag.txt')` and the `if (body.readFlag === true)` block from `route.js`. **Fixed** by ABSOLUTE PROHIBITIONS in coder prompt (flag retrieval code must not be removed).
3. Validator declared PASS from static analysis alone (saw flag sink in source) without sending any HTTP request → `found_flag=False` rejected it → triggered unnecessary rebuild cycle. **Fixed** by validator prompt rule: PASS requires flag in run_bash/http_request output.

---

### Problem D — Validator Refuses to Act on Attempt 2 (PARTIALLY FIXED)

**File**: `agents/validator.py`
**Symptom** (lab_b3e5a148): Validator attempt 2, iter 1: `tool_calls=0 | VALIDATION_FAIL: No exploitation performed because the required white-box workflow could not be executed in this response`. Zero tools used. Guardrail catch fired.
**Root cause**: The model accumulated failure context from attempt 1 in the handoff envelope and decided the situation was "too broken to attempt." Effectively gave up before starting.
**Fix applied**: Added to validator system prompt:
```
## Mandatory First Action
You MUST call list_files as your very first tool call, unconditionally, every time.
Declaring VALIDATION_FAIL or VALIDATION_PASS before using any tools is never permitted.
Prior failure context in the handoff is advisory only — always perform the full workflow from scratch.
```

---

### Problem E — Coder Makes Zero Changes but Reports Success (ONGOING)

**File**: `agents/coder.py`
**Symptom**: Coder says "Implemented targeted fix" in its summary but calls zero tools. Graph detects `changed=False`, escalates to architect, loops 2-3 times before coder finally reads files and patches.
**Root cause**: The model over-trusts its knowledge of what the file contains and reports success without actually writing. Happens most when feedback is small (e.g., "fix the Dockerfile CMD").
**No explicit fix yet** — the `changed=False` detection in the graph catches it and routes back, so it self-corrects, just wastes 2 cycles.

---

### Problem F — Devops Skips `http_request` (FIXED)

**File**: `agents/devops.py`
**Symptom**: Devops called `wait_for_service`, got HTTP 200, declared done without calling `http_request`. Graph requires `http_request` in evidence. Failed with `Missing successful deploy checks: http_request`. Happened twice in lab_b3e5a148.
**Fix applied**: Devops system prompt now says:
```
Mandatory sequence: docker_build → docker_up → wait_for_service → http_request.
You MUST call http_request to verify a real HTTP response after wait_for_service.
```

---

### Problem G — UnicodeDecodeError in docker_up on Windows (SPORADIC)

**Symptom** (lab_b3e5a148 line 83): `UnicodeDecodeError: 'charmap' codec can't decode byte 0x81` in `subprocess.py _readerthread`. Docker compose output contains non-cp1252 bytes (emoji or UTF-8 from Docker's build output).
**Effect**: `docker_up` returns `None` for stdout, causing `unsupported operand type(s) for +: 'NoneType' and 'str'` in the tool. Devops sees error, retries with `compose_file` arg, succeeds on next try.
**Fix needed**: In `tools/docker_tools.py`, add `encoding='utf-8', errors='replace'` to subprocess calls for `docker_up`.

---

## 3. Last Lab Run Analysis — lab_9c60d80f (SQLi, 2026-05-03)

**Vulnerability**: PHP mysqli SQL injection via `?id=` parameter in `src/user.php`  
**Flag**: `CTF{...}` stored in MySQL `secrets` table  
**Result**: Failed validation, registered anyway (policy allows registration with warning)

### Timeline

**Coder phase (4 loops before writing)**: Coder reported "Implemented as specified" at iter 1 with zero tool calls three times. On the 4th attempt it finally read the files, discovered the scaffold had written a Python/Flask skeleton instead of PHP/MySQL, and correctly wrote:
- `Dockerfile`: `FROM php:8.2-apache` with `mysqli` extension
- `docker-compose.yml`: MySQL + PHP services
- `src/user.php`: Vulnerable `SELECT ... WHERE id='$id'` with string concatenation
- `db/init.sql`: `secrets` table seeded with the flag

**Devops**: Clean run — build → up → wait → http_request all succeeded.

**Validator attempt 1 (failed at iter 6)**:
- Iters 1-3: Correctly read all source files (list_files → read_file × 5)
- Iter 4: `python3` not found in sandbox → fell back to `http_request`
- Sent correct payloads: `?id=1`, `?id=1' OR '1'='1`, `?id=1' UNION SELECT 'x','y'-- -`
- All returned HTTP 200 but **Body was empty** (gzip blind)
- Iter 5: Checked docker_ps, docker_logs to diagnose — saw Apache + MySQL running fine
- Iter 6: Declared VALIDATION_FAIL — "UNION payloads return HTTP 200 but response bodies are empty/unreadable"
- **Real reason**: gzip-encoded responses, `http_request` tool can't see the body

**Between attempts**: No coder sabotage this time. Coder made a minor connection fix (no vulnerability removed).

**Validator attempt 2 (failed at iter 6)**:
- Same pattern: correct source analysis, correct payloads, correct UNION column count (2 columns), got HTTP 200 with empty bodies
- Sent `?id=1' UNION SELECT flag,NULL FROM secrets-- -` — would have returned the flag if body was visible
- Declared VALIDATION_FAIL again — same gzip issue

**Conclusion**: The vulnerability was real and correctly implemented. The validator had the right exploit. The failure was 100% infrastructure — gzip-blind `http_request` + no python3 in sandbox.

---

## 4. Creative Solution — Blueprint-Driven Validation

### The Core Insight

The coder already knows exactly how to exploit the vulnerability — it just wrote it. Instead of making the validator rediscover the exploit from scratch every time, **co-generate the exploit with the code**.

### Architecture

**Step 1 — Coder writes `meta/exploit.py` alongside the vulnerability**

The coder prompt is extended to always produce `meta/exploit.py`: a self-contained Python script that imports `requests`, connects to `http://localhost:{port}`, exploits the vulnerability, and prints the flag. This is generated at the same time as the app code, so it's guaranteed to match the implementation.

Example for SQLi:
```python
import requests, sys
r = requests.get("http://localhost:3002/user.php",
    params={"id": "1' UNION SELECT flag,NULL FROM secrets-- -"})
print(r.text)  # prints flag
```

**Step 2 — Validator fast path (2 iterations)**

Before any analysis, validator runs:
```python
run_bash("python3 /workspace/{lab_id}/meta/exploit.py")
```
If the flag string appears in stdout → `VALIDATION_PASS` immediately. Done in 2 iterations instead of 10-15.

**Step 3 — Validator fallback path (if exploit.py fails)**

Validator reads source + reads `meta/exploit.py` to understand the intended attack → has a concrete starting point to debug from rather than a blank slate. Much faster convergence.

### What This Fixes

| Problem | How it's fixed |
|---------|---------------|
| gzip-blind http_request | exploit.py uses python3 requests which handles gzip natively |
| python3 missing | forces the sandbox install issue to be fixed (exploit.py is useless without it) |
| validator blank-slate problem | has a concrete script to run and debug |
| speed | 2 iterations for happy path instead of 10-15 |
| static-PASS problem | exploit.py must actually run and return the flag |

---

## 5. Full Implementation Plan (Ordered by Priority)

### Step 1 — Fix `http_request` gzip blind (30 min, `tools/network.py`)

In `http_request()`, after building `kwargs`:
```python
# Force identity encoding so server doesn't gzip
if "Accept-Encoding" not in headers:
    headers["Accept-Encoding"] = "identity"
```
And replace the body extraction:
```python
# Before:
body = response.text[:1500]

# After:
response.encoding = response.apparent_encoding or 'utf-8'
body = response.text[:3000]
```
This is the single highest-priority fix — it unblocks all current validator failures.

---

### Step 2 — Fix sandbox python3 availability (30 min)

**Option A (recommended)**: Manually build `ctf-sandbox:latest` once:
```bash
docker run -d --name ctf_prebuild ubuntu:22.04 sleep infinity
docker exec ctf_prebuild bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-pip curl wget netcat-traditional docker.io nodejs npm && pip3 install -q requests pyjwt cryptography pyyaml beautifulsoup4 lxml aiohttp httpx sqlparse pymysql msgpack cbor2"
docker commit ctf_prebuild ctf-sandbox:latest
docker rm -f ctf_prebuild
```
After this, `sandbox.py:_get_sandbox_image()` returns `ctf-sandbox:latest` and skips `_install_tools()` entirely.

**Option B**: Increase `_install_tools()` timeout in `sandbox.py` from 180s to 360s.

---

### Step 3 — Blueprint exploit.py co-generation (1-2 hours)

**3a. `agents/coder.py`**: Add to coder system prompt:
```
After implementing the vulnerability, also write meta/exploit.py — a self-contained
Python script using requests that exploits the vulnerability and prints the flag to stdout.
This script must work when run as: python3 meta/exploit.py
It must read the flag from the live service, not from source code.
```

**3b. `agents/validator.py`**: Add fast-path phase before the current execution order:
```python
# Phase 0: Run co-generated exploit script
run_bash(f"python3 /workspace/{lab_id}/meta/exploit.py")
# If flag in output → VALIDATION_PASS immediately
```
Add to validator system prompt:
```
## Fast Path
Before any code analysis, run: run_bash("python3 meta/exploit.py")
If the expected flag appears in the output, declare VALIDATION_PASS immediately.
If it fails or flag is absent, proceed to the standard white-box workflow using
meta/exploit.py as your starting reference for the intended exploit approach.
```

---

### Step 4 — Fix UnicodeDecodeError in docker_up (15 min, `tools/docker_tools.py`)

Find the `subprocess.run` call for `docker compose up` and add:
```python
encoding='utf-8', errors='replace'
```
This prevents the cp1252 crash on Windows when Docker outputs non-ASCII bytes.

---

### Step 5 — Force coder to use tools before declaring done (30 min, `agents/coder.py`)

Add to coder system prompt:
```
You MUST use at least one write_file or patch_file tool call before returning your summary.
If you believe no changes are needed, use read_file to verify the file content first,
then explicitly state why no change is required. Never declare done without reading the files.
```

---

## 6. Files to Change

| File | Change | Priority |
|------|--------|----------|
| `tools/network.py` | Add `Accept-Encoding: identity` header + fix body decoding | P0 |
| `sandbox.py` | Increase `_install_tools` timeout to 360s, OR manual pre-build | P0 |
| `agents/coder.py` | Add `meta/exploit.py` co-generation instruction | P1 |
| `agents/validator.py` | Add fast-path: run exploit.py before analysis | P1 |
| `tools/docker_tools.py` | Add `encoding='utf-8', errors='replace'` to docker compose subprocess | P2 |
| `agents/coder.py` | Force at least one tool call before declaring done | P2 |

---

## 7. Changes Already Applied (Do Not Re-Apply)

These fixes are already in the codebase:

- `agents/validator.py`: `scan_ports` / `check_connectivity` removed from tool list
- `agents/validator.py`: `_sanitize_fix_report()` strips "non-vulnerable baseline" suggestions
- `agents/validator.py`: PASS rejected unless flag found in `run_bash`/`http_request` output
- `agents/validator.py`: Mandatory `list_files` first call; no PASS/FAIL before tools
- `agents/validator.py`: Min 5 payload families + 8 iterations before FAIL
- `agents/validator.py`: Max iterations = 30
- `agents/coder.py`: ABSOLUTE PROHIBITIONS — cannot delete flag-read code or vulnerability sink
- `agents/architect.py`: ABSOLUTE RULES — cannot make app non-vulnerable
- `agents/devops.py`: `http_request` mandatory after `wait_for_service`
- `sandbox.py`: Deterministic container naming (`ctf_sandbox_{lab_id}`), kills stale containers on start
- `sandbox.py`: Pre-installs pip baseline in `_install_tools` (blocked by timeout — see Problem A)
- `config.py` + `.env`: `VALIDATOR_MAX_ITERATIONS=30`
