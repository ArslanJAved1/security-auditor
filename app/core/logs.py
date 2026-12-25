"""Logging that cannot repeat uploaded content."""

import logging
import traceback


def log_safely(log: logging.Logger, message: str, exc: BaseException) -> None:
    """Log where an error happened, not its text, which could quote an upload."""
    frames = traceback.extract_tb(exc.__traceback__)[-8:]
    where = " > ".join(f"{f.filename}:{f.lineno} {f.name}" for f in frames)
    log.error("%s: %s at %s", message, type(exc).__name__, where)
