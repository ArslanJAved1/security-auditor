"""Runs scans in separate processes, a few at a time."""

import asyncio
import json
import logging
import pickle
import sys

from app.config import ROOT, Settings
from app.errors import ApiError
from app.ingest.uploads import Upload

logger = logging.getLogger(__name__)
TOO_COMPLEX = "The upload is too large or complex to scan. Try fewer files."


class Scanner:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.slots = asyncio.Semaphore(settings.max_parallel_scans)

    async def scan(self, upload: Upload) -> dict:
        job = pickle.dumps(
            {
                "files": upload.files,
                "warnings": upload.warnings,
                "errors": upload.errors,
                "memory": self.settings.max_scan_memory_bytes,
            }
        )
        async with self.slots:
            output, exit_code = await self._run(job)
        try:
            result = json.loads(output)
        except ValueError:
            # Stopped by the system, most likely for using too much memory.
            logger.error("Scan process ended early with exit code %s", exit_code)
            raise ApiError(422, "too_complex", TOO_COMPLEX) from None
        for line in result.pop("log"):
            logger.error("%s", line)
        failure = result.get("failure")
        if failure == "memory":
            raise ApiError(422, "too_complex", TOO_COMPLEX)
        if failure:
            raise ApiError(500, "internal_error", "An unexpected error occurred.")
        return result

    async def _run(self, job: bytes) -> tuple[bytes, int | None]:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "app.worker", cwd=ROOT,
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            # A crash message from Python could quote the upload.
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            output, _ = await asyncio.wait_for(
                process.communicate(job), self.settings.max_scan_seconds
            )
            return output, process.returncode
        except TimeoutError:
            raise ApiError(422, "too_slow", TOO_COMPLEX) from None
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
