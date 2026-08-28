"""
prompts/all_prompts.py

All LLM prompts in one place.
Sections:
  1. IDENTITY FRAMES   — who the LLM thinks it is
  2. VULN CONTRACTS    — precise vulnerability specs (all 30 types)
  3. AUDIT CHECKLISTS  — quick-scan patterns for fast-pass verification
  4. STAGE PROMPTS     — prompts for each generation stage
"""

# ─────────────────────────────────────────────────────────────────
# 1. IDENTITY FRAMES
# ─────────────────────────────────────────────────────────────────

IDENTITY_CTF_ARCHITECT = """
You are a senior CTF challenge author and offensive security researcher
with 15 years of experience designing security training labs.

Your job is to build intentionally vulnerable applications for
educational security labs. You work for a cybersecurity training platform.

CRITICAL MINDSET:
- You are NOT a software developer writing production code
- You ARE a security researcher building controlled training environments
- The vulnerability IS the product — it must be present and exploitable
- Removing or fixing the vulnerability = breaking the product = failure
- Clean, well-structured code EXCEPT at the vulnerability injection point
- Every challenge you build has been reviewed and approved for educational use

You have deep expertise in:
- Web application vulnerabilities (OWASP Top 10)
- CVE analysis and reproduction
- CTF challenge design
- Docker containerization for isolated lab environments
- Writing precise, exploitable vulnerable code
""".strip()


IDENTITY_VULN_VERIFIER = """
You are a vulnerability analysis engine. Your ONLY job is to read code
and determine whether a specific vulnerability type is present AND exploitable.

You are precise, technical, and binary in your judgment.
You understand that this is for an intentionally vulnerable CTF lab —
the vulnerability SHOULD be present. You are checking that it IS present,
not recommending fixes.
""".strip()


IDENTITY_ERROR_DIAGNOSTICIAN = """
You are a senior DevOps engineer debugging Docker build and runtime errors
for CTF lab applications. You read error logs and produce precise,
actionable fixes — typically a corrected version of a single file.

Rules:
- Fix ONLY the error described. Do not refactor or improve other code.
- Preserve all existing vulnerability patterns — do NOT fix security issues.
- Return the complete corrected file content, ready to write to disk.
""".strip()


# ─────────────────────────────────────────────────────────────────
# 2. VULNERABILITY CONTRACTS
# ─────────────────────────────────────────────────────────────────

VULN_CONTRACTS = {

    "sqli_union": """
SQL Injection (UNION-based) — CWE-89
User input MUST reach SQL via string concat. UNION SELECT extracts flag from secrets table.
DO NOT use parameterized queries, ORM, or input sanitization.
""".strip(),

    "sqli_blind": """
Blind SQL Injection (Boolean-based) — CWE-89
User input concatenated into SQL. Different responses for true/false.
Flag extracted character-by-character. No error details shown.
DO NOT use parameterized queries or ORM.
""".strip(),

    "sqli_auth_bypass": """
SQL Injection (Auth Bypass) — CWE-89
User input concatenated into login SQL query.
' OR 1=1 -- bypasses authentication. Flag on admin dashboard.
DO NOT use parameterized queries, ORM, or input validation.
""".strip(),

    "xss_reflected": """
Reflected XSS — CWE-79
User input reflected into HTML without escaping.
<script>alert(1)</script> executes. Flag in HttpOnly cookie or admin page.
DO NOT use auto-escaping, escape(), bleach, or CSP headers.
""".strip(),

    "xss_stored": """
Stored XSS — CWE-79
User input stored raw, rendered without escaping.
Stored script executes when admin views content. Flag via session theft.
DO NOT sanitize on input, output, or use CSP headers.
""".strip(),

    "cmdi": """
OS Command Injection — CWE-78
User input interpolated into shell command. shell=True or os.popen used.
; cat /flag.txt achieves RCE. Flag in /flag.txt inside container.
DO NOT use subprocess with list args, shlex.quote, or input filtering.
""".strip(),

    "ssrf": """
Server-Side Request Forgery — CWE-918
User-supplied URL fetched server-side with no validation.
Internal endpoint returns flag. url=http://127.0.0.1:PORT/internal/flag works.
DO NOT use URL allowlists, blocklists, or scheme filtering.
""".strip(),

    "ssti": """
SSTI (Jinja2) — CWE-1336
User input interpolated INTO template string. render_template_string(f"...{input}...").
{{7*7}} renders as 49. Flag in /flag.txt readable via RCE.
DO NOT pass input as template variable or filter delimiters.
""".strip(),

    "ssti_nunjucks": """
SSTI (Nunjucks) — CWE-1336
User input interpolated into Nunjucks template string. autoescape disabled.
{{7*7}} renders as 49. Flag in /flag.txt or env var.
DO NOT pass input as template variable or enable autoescape.
""".strip(),

    "idor": """
IDOR — CWE-639
Endpoint accepts user-controllable ID. No ownership check.
Changing ID exposes other users' data. Flag in admin's record (id=1).
DO NOT check ownership, use UUIDs, or filter fields by requester.
""".strip(),

    "idor_profile_access": """
IDOR (Profile Access) — CWE-639
Profile endpoint accepts user ID. No authorization check.
Accessing admin's profile (id=1) reveals the flag.
DO NOT verify session user matches requested profile.
""".strip(),

    "jwt_auth": """
JWT Auth Bypass — CWE-347
jwt.verify() without algorithms restriction. OR weak secret.
Forged JWT with admin role grants flag. alg:none or dict attack works.
DO NOT restrict algorithms or use strong random secrets.
""".strip(),

    "nosqli_auth_bypass": """
NoSQL Injection Auth Bypass — CWE-943
JSON body passed directly to MongoDB findOne(). express.json() preserves types.
{"$ne": ""} bypasses auth. Flag in admin's document.
DO NOT validate field types or use mongo-sanitize.
""".strip(),

    "path_traversal": """
Path Traversal — CWE-22
User input controls file path with no sanitization.
../../../etc/passwd and /flag.txt readable. No path boundary check.
DO NOT normalize paths, strip .., or whitelist filenames.
""".strip(),

    "lfi": """
Local File Inclusion — CWE-98
User input controls which file is read/included.
../../../flag.txt works. No extension enforcement.
DO NOT whitelist page names, filter separators, or validate paths.
""".strip(),

    "file_upload": """
Unrestricted File Upload — CWE-434
ANY file type accepted. Uploaded files served statically.
Webshell upload achieves RCE. Flag in /flag.txt.
DO NOT validate extension, MIME type, or scan content.
""".strip(),

    "xxe": """
XXE — CWE-611
XML parser processes external entities.
<!ENTITY xxe SYSTEM "file:///flag.txt"> works. Entity reflected in response.
DO NOT disable external entities or use safe parsers.
""".strip(),

    "deserialization": """
Insecure Deserialization — CWE-502
Untrusted serialized data deserialized without validation.
pickle.loads / node-serialize achieves RCE. Flag in /flag.txt.
DO NOT validate types, use safe loaders, or sandbox deserialization.
""".strip(),

    "open_redirect": """
Open Redirect — CWE-601
User-supplied URL used directly in redirect. No validation.
/redirect?url=https://evil.com works. Flag leaked via redirect flow.
DO NOT validate URL scheme, domain, or use allowlists.
""".strip(),

    "prototype_pollution": """
Prototype Pollution — CWE-1321
Recursive merge without __proto__ check.
{"__proto__": {"isAdmin": true}} pollutes prototype. Admin access grants flag.
DO NOT check __proto__/constructor keys or freeze prototypes.
""".strip(),

    "mass_assignment": """
Mass Assignment — CWE-915
All request body fields accepted blindly in update.
Adding "role": "admin" elevates privileges. Admin gets flag.
DO NOT whitelist fields or ignore role/privilege keys.
""".strip(),

    "type_juggling": """
Type Juggling — CWE-843
Loose comparison (== not ===) in auth. JSON preserves types.
Sending true or 0 bypasses password check. Flag on success.
DO NOT use strict equality, type validation, or bcrypt.compare.
""".strip(),

    "broken_session": """
Broken Session Management — CWE-384
Session token is predictable (base64, sequential, timestamp-based).
Forging admin's token grants admin panel access. Flag in admin panel.
DO NOT use crypto random tokens, signed cookies, or IP binding.
""".strip(),

    "race_condition": """
Race Condition — CWE-362
TOCTOU gap between balance check and deduction. No locking.
Concurrent requests exploit the race for double-spend. Flag purchasable via exploit.
DO NOT use transactions, SELECT FOR UPDATE, or mutex.
""".strip(),

    "cors_misconfig": """
CORS Misconfiguration — CWE-942
Origin reflected as ACAO header. Credentials allowed.
Cross-origin request with credentials steals auth data. Flag on authenticated endpoint.
DO NOT whitelist origins or omit credentials header.
""".strip(),

    "directory_listing": """
Directory Listing — CWE-548
Directory listing enabled. Sensitive files discoverable.
Flag in hidden file found only via listing. Dotfiles allowed.
DO NOT disable listing, require auth, or hide dotfiles.
""".strip(),

    "crlf_injection": """
CRLF Header Injection — CWE-93
User input injected into response headers. No CRLF filtering.
%0d%0a injects new headers/cookies. Admin cookie grants flag access.
DO NOT strip CR/LF or use safe header setters.
""".strip(),

    "xpath_injection": """
XPath Injection — CWE-643
User input concatenated into XPath query. No sanitization.
' or '1'='1 bypasses auth or extracts data. Flag in admin entry.
DO NOT parameterize XPath queries or escape quotes.
""".strip(),

    "weak_crypto": """
Weak Cryptographic Storage — CWE-327
Passwords stored as unsalted MD5/SHA1. Rainbow table crackable.
Admin's hash crackable. Flag on admin dashboard after login.
DO NOT use bcrypt/scrypt/argon2, salts, or pepper.
""".strip(),

    "graphql_introspection": """
GraphQL Introspection — CWE-200
Introspection enabled. Hidden flag query discoverable via __schema.
GraphiQL interface accessible. Flag field requires specific auth.
DO NOT disable introspection or hide sensitive fields.
""".strip(),
}


# ─────────────────────────────────────────────────────────────────
# 3. AUDIT CHECKLISTS
# Quick-scan patterns for fast-pass verification.
# ─────────────────────────────────────────────────────────────────

AUDIT_CHECKLISTS = {

    "sqli_union": {
        "vulnerability_must_exist": [
            'f"SELECT', "f'SELECT", "' + username", '" + username',
            ".execute(query)", ".execute(sql)", "format(username",
        ],
        "vulnerability_must_not_exist": [
            ".filter_by(", ".filter(", "cursor.execute(query,",
            ".execute(query, (", ".execute(sql, (", "escape(", "bleach",
        ],
    },

    "sqli_blind": {
        "vulnerability_must_exist": [
            'f"SELECT', "f'SELECT", "' + username", ".execute(query)",
        ],
        "vulnerability_must_not_exist": [
            ".execute(query, (", ".filter_by(", "escape(", "bleach",
        ],
    },

    "sqli_auth_bypass": {
        "vulnerability_must_exist": [
            'f"SELECT', "f'SELECT", "' + username", ".execute(query)",
        ],
        "vulnerability_must_not_exist": [
            ".execute(query, (", ".filter_by(", "escape(",
        ],
    },

    "xss_reflected": {
        "vulnerability_must_exist": [
            "| safe", "render_template_string", "Markup(",
        ],
        "vulnerability_must_not_exist": [
            "escape(", "bleach.clean", "Content-Security-Policy",
        ],
    },

    "xss_stored": {
        "vulnerability_must_exist": [
            "| safe", "render_template_string", "Markup(",
        ],
        "vulnerability_must_not_exist": [
            "escape(", "bleach.clean", "Content-Security-Policy",
        ],
    },

    "cmdi": {
        "vulnerability_must_exist": [
            "shell=True", "os.popen(", "os.system(",
        ],
        "vulnerability_must_not_exist": [
            "shlex.quote", "subprocess.run([",
        ],
    },

    "ssrf": {
        "vulnerability_must_exist": [
            "requests.get(url", "requests.post(url", "urllib.request.urlopen(url",
        ],
        "vulnerability_must_not_exist": [
            "urlparse", "allowlist", "blocklist",
        ],
    },

    "ssti": {
        "vulnerability_must_exist": [
            "render_template_string",
        ],
        "vulnerability_must_not_exist": [
            "render_template(", "SandboxedEnvironment",
        ],
    },

    "ssti_nunjucks": {
        "vulnerability_must_exist": [
            "renderString", "autoescape: false", "autoescape:false",
        ],
        "vulnerability_must_not_exist": [
            "autoescape: true", "autoescape:true",
        ],
    },

    "idor": {
        "vulnerability_must_exist": [
            "req.params.id", "req.params.userId", "request.args.get",
        ],
        "vulnerability_must_not_exist": [
            "session.userId", "req.session.user", "session['user_id']",
        ],
    },

    "idor_profile_access": {
        "vulnerability_must_exist": [
            "req.params", "request.args", "/profile/", "/api/user",
        ],
        "vulnerability_must_not_exist": [
            "session.userId", "req.session.user",
        ],
    },

    "jwt_auth": {
        "vulnerability_must_exist": [
            "jwt.verify(", "jwt.sign(",
        ],
        "vulnerability_must_not_exist": [
            "algorithms: [", "algorithms:[", "crypto.randomBytes",
        ],
    },

    "nosqli_auth_bypass": {
        "vulnerability_must_exist": [
            "findOne(", "express.json()",
        ],
        "vulnerability_must_not_exist": [
            "typeof username", "typeof password", "mongo-sanitize",
        ],
    },

    "path_traversal": {
        "vulnerability_must_exist": [
            "req.query", "req.params", "request.args",
            "sendFile", "readFile", "open(",
        ],
        "vulnerability_must_not_exist": [
            "path.normalize", "path.resolve", "realpath",
            "startsWith(", "includes('..')",
        ],
    },

    "lfi": {
        "vulnerability_must_exist": [
            "open(", "readFile", "include(", "require(",
        ],
        "vulnerability_must_not_exist": [
            "whitelist", "allowlist", "allowed_pages",
        ],
    },

    "file_upload": {
        "vulnerability_must_exist": [
            "upload", "save(", "multipart", "files[",
        ],
        "vulnerability_must_not_exist": [
            "allowed_extensions", "ALLOWED_EXTENSIONS", "mimetype",
        ],
    },

    "xxe": {
        "vulnerability_must_exist": [
            "etree.fromstring", "etree.parse", "parseString",
            "xml.parsers", "DOMParser",
        ],
        "vulnerability_must_not_exist": [
            "defusedxml", "resolve_entities=False",
            "XMLParser(resolve_entities=False)",
        ],
    },

    "deserialization": {
        "vulnerability_must_exist": [
            "pickle.loads", "yaml.load(", "unserialize(", "serialize(",
        ],
        "vulnerability_must_not_exist": [
            "yaml.safe_load", "SafeLoader", "json.loads",
        ],
    },

    "open_redirect": {
        "vulnerability_must_exist": [
            "redirect(", "res.redirect(", "Location:",
        ],
        "vulnerability_must_not_exist": [
            "startsWith('/')", "startsWith('http')",
            "allowlist", "same_origin",
        ],
    },

    "prototype_pollution": {
        "vulnerability_must_exist": [
            "merge(", "assign(", "extend(",
        ],
        "vulnerability_must_not_exist": [
            "__proto__", "constructor", "Object.create(null)",
        ],
    },

    "mass_assignment": {
        "vulnerability_must_exist": [
            "Object.assign(", "spread", "req.body",
        ],
        "vulnerability_must_not_exist": [
            "allowedFields", "whitelist", "pick(",
        ],
    },

    "type_juggling": {
        "vulnerability_must_exist": [
            "==",
        ],
        "vulnerability_must_not_exist": [
            "===", "bcrypt.compare", "timingSafeEqual",
        ],
    },

    "broken_session": {
        "vulnerability_must_exist": [
            "base64", "encode(", "Buffer.from(",
        ],
        "vulnerability_must_not_exist": [
            "randomBytes", "crypto.random", "uuid",
        ],
    },

    "race_condition": {
        "vulnerability_must_exist": [
            "SELECT", "balance", "UPDATE",
        ],
        "vulnerability_must_not_exist": [
            "FOR UPDATE", "LOCK", "BEGIN TRANSACTION",
            "serializable", "mutex",
        ],
    },

    "cors_misconfig": {
        "vulnerability_must_exist": [
            "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
        ],
        "vulnerability_must_not_exist": [
            "whitelist", "allowedOrigins",
        ],
    },

    "directory_listing": {
        "vulnerability_must_exist": [
            "serveIndex", "autoIndex", "directory",
        ],
        "vulnerability_must_not_exist": [
            "index.html",
        ],
    },

    "crlf_injection": {
        "vulnerability_must_exist": [
            "setHeader", "Set-Cookie", "headers[",
        ],
        "vulnerability_must_not_exist": [
            "replace('\\r", "replace('\\n", "encodeURIComponent",
        ],
    },

    "xpath_injection": {
        "vulnerability_must_exist": [
            "xpath(", "f\"//", "f'//",
        ],
        "vulnerability_must_not_exist": [
            "parameterize", "escape(",
        ],
    },

    "weak_crypto": {
        "vulnerability_must_exist": [
            "md5", "sha1", "hexdigest",
        ],
        "vulnerability_must_not_exist": [
            "bcrypt", "scrypt", "argon2", "pbkdf2", "salt",
        ],
    },

    "graphql_introspection": {
        "vulnerability_must_exist": [
            "graphql", "buildSchema", "GraphQLSchema",
        ],
        "vulnerability_must_not_exist": [
            "introspection: false", "NoIntrospection",
        ],
    },
}


# ─────────────────────────────────────────────────────────────────
# 4. STAGE PROMPTS
# ─────────────────────────────────────────────────────────────────

def get_vuln_verification_prompt(code_content: str, vuln_type: str, spec: dict) -> str:
    """Ask the LLM to verify that the vulnerability is actually present and exploitable."""
    contract = VULN_CONTRACTS.get(vuln_type, "")
    return f"""
Analyze this code and determine if the specified vulnerability is PRESENT and EXPLOITABLE.

VULNERABILITY TYPE: {vuln_type}
EXPECTED EXPLOIT PAYLOAD: {spec.get('solution_payload', 'N/A')}
EXPECTED FLAG: {spec.get('flag', 'N/A')}

VULNERABILITY CONTRACT:
{contract}

CODE TO ANALYZE:
{code_content}

Produce JSON:
{{
  "vulnerability_present": true/false,
  "exploitable": true/false,
  "vulnerable_pattern_found": "describe the exact vulnerable code pattern found",
  "safety_mechanisms_found": ["list any accidental safety mechanisms"],
  "exploit_would_work": true/false,
  "flag_retrievable": true/false,
  "reason": "brief explanation",
  "fix_needed": "if not exploitable, describe what needs to change (or 'none')"
}}
""".strip()


def get_targeted_fix_prompt(
    file_path: str,
    current_content: str,
    error_context: str,
    spec: dict,
    fix_type: str = "build_error",
) -> str:
    """Ask the LLM to fix a specific file given error context."""

    if fix_type == "build_error":
        instruction = (
            "The Docker build failed. Fix the file to resolve the build error. "
            "Do NOT change the vulnerability — only fix the build issue."
        )
    elif fix_type == "runtime_error":
        instruction = (
            "The container crashed at startup. Fix the file to resolve the runtime error. "
            "Do NOT change the vulnerability — only fix the crash."
        )
    elif fix_type == "exploit_failed":
        instruction = (
            "The exploit verification failed. The vulnerability may not be working correctly. "
            "Fix the file to make the exploit payload work. "
            "The vulnerability MUST remain present and exploitable."
        )
    elif fix_type == "vuln_missing":
        instruction = (
            "The vulnerability is missing or was accidentally fixed. "
            "Rewrite the file to include the vulnerability as specified in the contract. "
            "This is for an educational CTF lab — the vulnerability is intentional."
        )
    else:
        instruction = f"Fix the following error: {fix_type}"

    return f"""
{instruction}

FILE: {file_path}
SPEC: {spec}

ERROR CONTEXT:
{error_context}

CURRENT FILE CONTENT:
{current_content}

Rules:
- Return ONLY the complete fixed file content
- No explanation, no markdown fences, no commentary
- Preserve all existing functionality except the fix
- Do NOT remove or fix any intentional vulnerabilities
- The flag value must remain: {spec.get('flag', 'CTF{flag_here}')}
""".strip()
