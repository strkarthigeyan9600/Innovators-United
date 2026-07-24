from fingerprint.parser import generate_hash, parse_tls_extensions, parse_ciphers

class JA4Fingerprint:
    def __init__(self, method: str, version: str, ciphers: list, extensions: list, alpn: str = "00"):
        self.method = method.lower()
        self.version = version
        self.ciphers = ciphers
        self.extensions = extensions
        self.alpn = alpn

    def generate(self) -> str:
        """
        Generate a JA4 fingerprint: a_b_c
        a: protocol_tlsversion_sni_cipherscount_extcount_alpn
        b: hash of sorted ciphers
        c: hash of sorted extensions
        """
        # Part A (Simulated basic construction for demonstration)
        protocol = "t" if self.version.startswith("1") else "q" # tcp vs quic
        tls_ver = self.version.replace(".", "")
        sni = "d" # domain exists
        c_count = f"{len(self.ciphers):02d}"
        e_count = f"{len(self.extensions):02d}"
        
        part_a = f"{protocol}{tls_ver}{sni}{c_count}{e_count}{self.alpn}"
        
        # Part B
        parsed_ciphers = parse_ciphers(self.ciphers)
        part_b = generate_hash(parsed_ciphers)
        
        # Part C
        parsed_exts = parse_tls_extensions(self.extensions)
        part_c = generate_hash(parsed_exts)
        
        return f"{part_a}_{part_b}_{part_c}"

def identify_client(ja4_string: str) -> str:
    """Check JA4 against known signatures (simulated database)."""
    # Example known bad fingerprints
    KNOWN_BOTS = {
        "t13d040600_83d34ed173ea_000000000000": "Generic Go HTTP Client Bot",
        "t12d110800_44321356f62d_000000000000": "Known Scraper"
    }
    return KNOWN_BOTS.get(ja4_string, "Unknown/Legitimate")
