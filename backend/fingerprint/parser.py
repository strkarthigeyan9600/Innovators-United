import hashlib

def generate_hash(data: str) -> str:
    """Generate a 12-character SHA256 hash for JA4 components."""
    if not data:
        return "000000000000"
    return hashlib.sha256(data.encode('utf-8')).hexdigest()[:12]

def parse_tls_extensions(extensions: list) -> str:
    """Simulate parsing TLS extensions for JA4."""
    if not extensions:
        return ""
    # Filter out SNI and ALPN, sort remaining, join with comma
    filtered = sorted([ext for ext in extensions if ext not in ['0', '16']])
    return ",".join(filtered)

def parse_ciphers(ciphers: list) -> str:
    """Simulate parsing cipher suites for JA4."""
    if not ciphers:
        return ""
    return ",".join(sorted(ciphers))
