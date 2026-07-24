import os


def is_protection_enabled() -> bool:
    value = os.getenv("ARES_PROTECTION_ENABLED", "1").strip().lower()
    return value not in {"0", "false", "no", "off"}
