"""
skills/catalog.py — Central registry of all vulnerability types.

Each entry defines:
  - name:           Human-readable name
  - cwe:            CWE identifier
  - owasp:          OWASP Top 10 category
  - category:       Broad grouping (injection, auth, file_access, etc.)
  - best_language:  Default language when user doesn't specify
  - best_framework: Default framework when user doesn't specify
  - languages:      All supported languages for this vuln type
  - frameworks:     All supported frameworks (keyed by language)
"""

VULN_CATALOG = {

    # ── SQL Injection variants ──────────────────────────────────────────────
    "sqli_union": {
        "name": "SQL Injection (UNION-based)",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript", "php"],
        "frameworks": {"python": ["flask"], "javascript": ["express"], "php": ["vanilla"]},
    },
    "sqli_blind": {
        "name": "SQL Injection (Blind / Boolean-based)",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "sqli_auth_bypass": {
        "name": "SQL Injection (Authentication Bypass)",
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript", "php"],
        "frameworks": {"python": ["flask"], "javascript": ["express"], "php": ["vanilla"]},
    },

    # ── XSS variants ────────────────────────────────────────────────────────
    "xss_reflected": {
        "name": "Cross-Site Scripting (Reflected)",
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "xss_stored": {
        "name": "Cross-Site Scripting (Stored)",
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },

    # ── Command / Code Injection ────────────────────────────────────────────
    "cmdi": {
        "name": "OS Command Injection",
        "cwe": "CWE-78",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },

    # ── SSRF ────────────────────────────────────────────────────────────────
    "ssrf": {
        "name": "Server-Side Request Forgery",
        "cwe": "CWE-918",
        "owasp": "A10:2021 SSRF",
        "category": "ssrf",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },

    # ── SSTI variants ──────────────────────────────────────────────────────
    "ssti": {
        "name": "Server-Side Template Injection (Jinja2)",
        "cwe": "CWE-1336",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python"],
        "frameworks": {"python": ["flask"]},
    },
    "ssti_nunjucks": {
        "name": "Server-Side Template Injection (Nunjucks)",
        "cwe": "CWE-1336",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript"],
        "frameworks": {"javascript": ["express"]},
    },

    # ── IDOR variants ──────────────────────────────────────────────────────
    "idor": {
        "name": "Insecure Direct Object Reference",
        "cwe": "CWE-639",
        "owasp": "A01:2021 Broken Access Control",
        "category": "access_control",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "idor_profile_access": {
        "name": "IDOR — Profile / Account Access",
        "cwe": "CWE-639",
        "owasp": "A01:2021 Broken Access Control",
        "category": "access_control",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },

    # ── Auth ────────────────────────────────────────────────────────────────
    "jwt_auth": {
        "name": "JWT Authentication Bypass",
        "cwe": "CWE-347",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "auth",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript", "python"],
        "frameworks": {"javascript": ["express"], "python": ["flask"]},
    },
    "nosqli_auth_bypass": {
        "name": "NoSQL Injection (Authentication Bypass)",
        "cwe": "CWE-943",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript"],
        "frameworks": {"javascript": ["express"]},
    },

    # ═══════════════════════════════════════════════════════════════════════
    # NEW VULNERABILITY TYPES
    # ═══════════════════════════════════════════════════════════════════════

    "path_traversal": {
        "name": "Path / Directory Traversal",
        "cwe": "CWE-22",
        "owasp": "A01:2021 Broken Access Control",
        "category": "file_access",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "lfi": {
        "name": "Local File Inclusion",
        "cwe": "CWE-98",
        "owasp": "A03:2021 Injection",
        "category": "file_access",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript", "php"],
        "frameworks": {"python": ["flask"], "javascript": ["express"], "php": ["vanilla"]},
    },
    "file_upload": {
        "name": "Unrestricted File Upload",
        "cwe": "CWE-434",
        "owasp": "A04:2021 Insecure Design",
        "category": "file_access",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "xxe": {
        "name": "XML External Entity Injection",
        "cwe": "CWE-611",
        "owasp": "A05:2021 Security Misconfiguration",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "deserialization": {
        "name": "Insecure Deserialization",
        "cwe": "CWE-502",
        "owasp": "A08:2021 Software and Data Integrity",
        "category": "code_execution",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "open_redirect": {
        "name": "Open Redirect",
        "cwe": "CWE-601",
        "owasp": "A01:2021 Broken Access Control",
        "category": "redirect",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "prototype_pollution": {
        "name": "Prototype Pollution",
        "cwe": "CWE-1321",
        "owasp": "A03:2021 Injection",
        "category": "code_execution",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript"],
        "frameworks": {"javascript": ["express"]},
    },
    "mass_assignment": {
        "name": "Mass Assignment / Over-Posting",
        "cwe": "CWE-915",
        "owasp": "A04:2021 Insecure Design",
        "category": "access_control",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript", "python"],
        "frameworks": {"javascript": ["express"], "python": ["flask"]},
    },
    "type_juggling": {
        "name": "Type Juggling / Confusion",
        "cwe": "CWE-843",
        "owasp": "A04:2021 Insecure Design",
        "category": "logic",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript"],
        "frameworks": {"javascript": ["express"]},
    },
    "broken_session": {
        "name": "Broken Session Management",
        "cwe": "CWE-384",
        "owasp": "A07:2021 Identification and Auth Failures",
        "category": "auth",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript", "python"],
        "frameworks": {"javascript": ["express"], "python": ["flask"]},
    },
    "race_condition": {
        "name": "Race Condition / TOCTOU",
        "cwe": "CWE-362",
        "owasp": "A04:2021 Insecure Design",
        "category": "logic",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "cors_misconfig": {
        "name": "CORS Misconfiguration",
        "cwe": "CWE-942",
        "owasp": "A05:2021 Security Misconfiguration",
        "category": "access_control",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript", "python"],
        "frameworks": {"javascript": ["express"], "python": ["flask"]},
    },
    "directory_listing": {
        "name": "Directory Listing / Information Disclosure",
        "cwe": "CWE-548",
        "owasp": "A05:2021 Security Misconfiguration",
        "category": "info_disclosure",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript", "python"],
        "frameworks": {"javascript": ["express"], "python": ["flask"]},
    },
    "crlf_injection": {
        "name": "CRLF / HTTP Header Injection",
        "cwe": "CWE-93",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "xpath_injection": {
        "name": "XPath Injection",
        "cwe": "CWE-643",
        "owasp": "A03:2021 Injection",
        "category": "injection",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python"],
        "frameworks": {"python": ["flask"]},
    },
    "weak_crypto": {
        "name": "Weak Cryptographic Storage",
        "cwe": "CWE-327",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "flask",
        "languages": ["python", "javascript"],
        "frameworks": {"python": ["flask"], "javascript": ["express"]},
    },
    "graphql_introspection": {
        "name": "GraphQL Introspection / Injection",
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "category": "injection",
        "best_language": "javascript",
        "best_framework": "express",
        "languages": ["javascript", "python"],
        "frameworks": {"javascript": ["express"], "python": ["flask"]},
    },

    # ══════════════════════════════════════════════════════════════════════════
    # CRYPTO CHALLENGES — Python TCP socket server, player connects via nc
    # scaffold_framework: "python_script"
    # ══════════════════════════════════════════════════════════════════════════

    "crypto_rsa_small_e": {
        "name": "RSA Small Public Exponent (e=3) — Cube Root Attack",
        "cwe": "CWE-326",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
    "crypto_rsa_common_modulus": {
        "name": "RSA Common Modulus Attack",
        "cwe": "CWE-326",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
    "crypto_xor_repeating_key": {
        "name": "XOR Repeating-Key Cipher",
        "cwe": "CWE-327",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
    "crypto_ecb_byte_at_a_time": {
        "name": "AES-ECB Byte-at-a-Time Oracle",
        "cwe": "CWE-327",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
    "crypto_cbc_padding_oracle": {
        "name": "AES-CBC Padding Oracle Attack",
        "cwe": "CWE-327",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
    "crypto_hash_length_extension": {
        "name": "Hash Length Extension Attack (MD5/SHA1)",
        "cwe": "CWE-327",
        "owasp": "A02:2021 Cryptographic Failures",
        "category": "crypto",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },

    # ══════════════════════════════════════════════════════════════════════════
    # NETWORK CHALLENGES — custom TCP protocol servers
    # scaffold_framework: "python_script"
    # ══════════════════════════════════════════════════════════════════════════

    "network_tcp_service": {
        "name": "Custom TCP Service Exploitation",
        "cwe": "CWE-20",
        "owasp": "A03:2021 Injection",
        "category": "network",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
    "network_protocol_exploit": {
        "name": "Protocol State Machine / Auth Bypass",
        "cwe": "CWE-287",
        "owasp": "A07:2021 Identification and Auth Failures",
        "category": "network",
        "best_language": "python",
        "best_framework": "python_script",
        "languages": ["python"],
        "frameworks": {"python": ["python_script"]},
    },
}


def get_vuln_catalog() -> dict:
    """Return the full catalog for the /capabilities endpoint."""
    return {
        vuln_id: {
            "name": info["name"],
            "cwe": info["cwe"],
            "owasp": info["owasp"],
            "category": info["category"],
            "best_language": info["best_language"],
            "best_framework": info["best_framework"],
            "supported_languages": info["languages"],
            "supported_frameworks": info["frameworks"],
        }
        for vuln_id, info in VULN_CATALOG.items()
    }


def get_best_language(vuln_type: str) -> tuple[str, str]:
    """Return (language, framework) defaults for a given vuln type."""
    entry = VULN_CATALOG.get(vuln_type)
    if not entry:
        return ("javascript", "express")  # safe fallback
    return (entry["best_language"], entry["best_framework"])


def get_supported_languages(vuln_type: str) -> list[str]:
    """Return list of supported languages for a vuln type."""
    entry = VULN_CATALOG.get(vuln_type)
    return entry["languages"] if entry else ["python", "javascript"]


def list_vuln_types() -> list[str]:
    """Return sorted list of all vulnerability type IDs."""
    return sorted(VULN_CATALOG.keys())
