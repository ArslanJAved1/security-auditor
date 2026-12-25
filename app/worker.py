"""One scan in its own process: python -m app.worker

Reads the files from standard input and writes the result, as JSON, to standard
output. A separate process keeps a long scan from slowing the server, and can be
stopped when it takes too long or needs too much memory.
"""

import json
import logging
import pickle
import sys
from dataclasses import asdict

from app.core.engine import audit
from app.core.logs import log_safely


class _Collect(logging.Handler):
    """Hands log lines to the server, so nothing else reaches its log."""

    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


def _limit_memory(size: int) -> None:
    try:
        import resource
    except ImportError:
        return  # not available on Windows
    resource.setrlimit(resource.RLIMIT_AS, (size, size))


def _prepare_for_ai(result) -> dict | None:
    """None when it fails: then nothing is sent, and the scan is still saved."""
    from app.ai.redact import prepare

    try:
        return prepare(result)
    except Exception as exc:
        log_safely(logging.getLogger("app.ai"), "Preparing the AI review failed", exc)
        return None


def main() -> None:
    job = pickle.load(sys.stdin.buffer)  # written by the server, not the user
    _limit_memory(job["memory"])
    log = _Collect()
    logging.getLogger("app").addHandler(log)
    logging.getLogger("app").propagate = False
    try:
        result = audit(job["files"], job["warnings"], job["errors"])
        output = {
            "file_count": result.parsed.files_read,
            "resource_count": len(result.parsed.resources),
            "passed_checks": result.passed,
            "risk": asdict(result.risk),
            "warnings": [asdict(i) for i in result.parsed.warnings],
            "file_errors": [asdict(i) for i in result.parsed.errors],
            "findings": [asdict(f) for f in result.findings],
        }
        if job.get("for_ai"):
            output["ai"] = _prepare_for_ai(result)
    except MemoryError:
        output = {"failure": "memory"}
    except Exception as exc:
        # The type only: its text could quote the upload.
        output = {"failure": "internal"}
        log.lines.append(f"Scan failed: {type(exc).__name__}")
    output["log"] = log.lines
    sys.stdout.write(json.dumps(output))


if __name__ == "__main__":
    main()
