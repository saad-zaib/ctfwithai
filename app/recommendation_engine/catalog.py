"""
Central catalog of all CTF challenge types with metadata.
Used by synthetic data generator and recommendation scoring.
"""

VULN_CATALOG = {
    # ── Web / Injection ───────────────────────────────────────────────────────
    "sqli_union":            {"category": "Web",     "difficulty": 1, "tags": ["sql", "injection", "database"]},
    "sqli_blind":            {"category": "Web",     "difficulty": 2, "tags": ["sql", "injection", "blind"]},
    "sqli_auth_bypass":      {"category": "Web",     "difficulty": 1, "tags": ["sql", "auth", "bypass"]},
    "xss_reflected":         {"category": "Web",     "difficulty": 1, "tags": ["xss", "client-side"]},
    "xss_stored":            {"category": "Web",     "difficulty": 2, "tags": ["xss", "persistent"]},
    "cmdi":                  {"category": "Web",     "difficulty": 2, "tags": ["command", "injection", "rce"]},
    "ssrf":                  {"category": "Web",     "difficulty": 2, "tags": ["ssrf", "network"]},
    "ssti":                  {"category": "Web",     "difficulty": 2, "tags": ["template", "injection", "rce"]},
    "ssti_nunjucks":         {"category": "Web",     "difficulty": 2, "tags": ["template", "nodejs"]},
    "idor":                  {"category": "Web",     "difficulty": 1, "tags": ["access_control", "idor"]},
    "idor_profile_access":   {"category": "Web",     "difficulty": 1, "tags": ["access_control", "idor"]},
    "jwt_auth":              {"category": "Web",     "difficulty": 2, "tags": ["jwt", "auth", "token"]},
    "nosqli_auth_bypass":    {"category": "Web",     "difficulty": 2, "tags": ["nosql", "injection", "auth"]},
    "path_traversal":        {"category": "Web",     "difficulty": 1, "tags": ["path", "lfi", "files"]},
    "lfi":                   {"category": "Web",     "difficulty": 2, "tags": ["lfi", "files", "inclusion"]},
    "file_upload":           {"category": "Web",     "difficulty": 2, "tags": ["upload", "rce", "files"]},
    "xxe":                   {"category": "Web",     "difficulty": 2, "tags": ["xxe", "xml", "injection"]},
    "deserialization":       {"category": "Web",     "difficulty": 3, "tags": ["deserial", "rce", "java"]},
    "open_redirect":         {"category": "Web",     "difficulty": 1, "tags": ["redirect", "phishing"]},
    "prototype_pollution":   {"category": "Web",     "difficulty": 3, "tags": ["prototype", "nodejs", "rce"]},
    "mass_assignment":       {"category": "Web",     "difficulty": 2, "tags": ["mass_assign", "api"]},
    "type_juggling":         {"category": "Web",     "difficulty": 2, "tags": ["php", "type", "logic"]},
    "broken_session":        {"category": "Web",     "difficulty": 2, "tags": ["session", "auth"]},
    "race_condition":        {"category": "Web",     "difficulty": 3, "tags": ["race", "concurrent", "logic"]},
    "cors_misconfig":        {"category": "Web",     "difficulty": 2, "tags": ["cors", "access_control"]},
    "directory_listing":     {"category": "Web",     "difficulty": 1, "tags": ["info_disclosure", "files"]},
    "crlf_injection":        {"category": "Web",     "difficulty": 2, "tags": ["crlf", "injection", "headers"]},
    "xpath_injection":       {"category": "Web",     "difficulty": 2, "tags": ["xpath", "xml", "injection"]},
    "graphql_introspection": {"category": "Web",     "difficulty": 1, "tags": ["graphql", "api", "info"]},
    # ── Crypto ────────────────────────────────────────────────────────────────
    "weak_crypto":               {"category": "Crypto",  "difficulty": 1, "tags": ["crypto", "weak", "hash"]},
    "crypto_rsa_small_e":        {"category": "Crypto",  "difficulty": 2, "tags": ["rsa", "math", "cube_root"]},
    "crypto_rsa_common_modulus": {"category": "Crypto",  "difficulty": 3, "tags": ["rsa", "math", "gcd"]},
    "crypto_xor_repeating_key":  {"category": "Crypto",  "difficulty": 1, "tags": ["xor", "stream", "key"]},
    "crypto_ecb_byte_at_a_time": {"category": "Crypto",  "difficulty": 2, "tags": ["aes", "ecb", "oracle"]},
    "crypto_cbc_padding_oracle": {"category": "Crypto",  "difficulty": 3, "tags": ["aes", "cbc", "oracle", "padding"]},
    "crypto_hash_length_extension": {"category": "Crypto", "difficulty": 3, "tags": ["hash", "sha", "extension"]},
    # ── Network ───────────────────────────────────────────────────────────────
    "network_tcp_service":     {"category": "Network", "difficulty": 1, "tags": ["tcp", "socket", "protocol"]},
    "network_protocol_exploit":{"category": "Network", "difficulty": 3, "tags": ["protocol", "state_machine", "exploit"]},
}

# Category display order for UI
CATEGORY_ORDER = ["Web", "Crypto", "Network", "OS/Privesc", "Forensics", "Reversing", "Pwn"]

# Prerequisite map: solving A makes B more likely to be next
PREREQ_GRAPH = {
    "xss_reflected":         ["xss_stored"],
    "sqli_union":            ["sqli_blind", "sqli_auth_bypass"],
    "sqli_blind":            ["nosqli_auth_bypass"],
    "path_traversal":        ["lfi"],
    "lfi":                   ["file_upload"],
    "idor":                  ["idor_profile_access", "mass_assignment"],
    "ssti":                  ["ssti_nunjucks", "prototype_pollution"],
    "weak_crypto":           ["crypto_xor_repeating_key", "crypto_rsa_small_e"],
    "crypto_xor_repeating_key":  ["crypto_ecb_byte_at_a_time"],
    "crypto_rsa_small_e":        ["crypto_rsa_common_modulus"],
    "crypto_ecb_byte_at_a_time": ["crypto_cbc_padding_oracle"],
    "crypto_cbc_padding_oracle": ["crypto_hash_length_extension"],
    "network_tcp_service":       ["network_protocol_exploit"],
    "jwt_auth":              ["broken_session"],
    "deserialization":       ["prototype_pollution", "race_condition"],
}

ALL_VULN_TYPES = list(VULN_CATALOG.keys())
NUM_CHALLENGES = len(ALL_VULN_TYPES)
CHALLENGE_IDX  = {vt: i for i, vt in enumerate(ALL_VULN_TYPES)}
