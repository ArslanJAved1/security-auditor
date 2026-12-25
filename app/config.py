"""Runtime settings, overridable with AUDITOR_* environment variables."""

import os
from dataclasses import dataclass, fields
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "app" / "static"
MB = 1024 * 1024


@dataclass(frozen=True)
class Settings:
    database_url: str = f"sqlite:///{ROOT / 'data' / 'auditor.db'}"
    # Localhost only: the MVP has no authentication.
    host: str = "127.0.0.1"
    port: int = 8000
    # Names this server answers to, separated by commas.
    allowed_hosts: str = "localhost,127.0.0.1,[::1]"

    max_upload_bytes: int = 5 * MB
    max_files: int = 50
    # Text to scan after unzipping. Scanning needs about 430 MB of memory per MB.
    max_unzipped_bytes: int = 5 * MB
    max_scan_seconds: int = 120
    max_scan_memory_bytes: int = 3 * 1024 * MB
    max_parallel_scans: int = 2

    # Lets users ask Anthropic's AI to comment on a scan. Only "on" turns it on.
    ai_review: bool = False

    @classmethod
    def from_env(cls) -> "Settings":
        values = {}
        for item in fields(cls):
            text = os.getenv(f"AUDITOR_{item.name.upper()}")
            if text is not None:
                if item.type is bool:
                    values[item.name] = text.strip().lower() == "on"
                else:
                    values[item.name] = int(text) if item.type is int else text
        return cls(**values)
