"""Turns an upload request into named files, held in memory only."""

from collections.abc import AsyncIterator
from dataclasses import dataclass, field

from fastapi import Request
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from app.config import Settings
from app.core.resources import Issue
from app.core.values import clean
from app.errors import ApiError
from app.ingest.archive import SizeLimit, is_system_file, read_zip, safe_name

# Room for multipart headers around the files themselves.
OVERHEAD = 200 * 1024
MAX_SCAN_NAME = 200


@dataclass
class Upload:
    name: str
    files: dict[str, bytes] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)  # in a zip, but not a type we scan
    warnings: list[Issue] = field(default_factory=list)
    errors: list[Issue] = field(default_factory=list)


def _too_large(settings: Settings) -> ApiError:
    megabytes = f"{settings.max_upload_bytes / 1024 / 1024:g} MB"
    return ApiError(413, "upload_too_large", f"Uploads are limited to {megabytes}.")


def _too_many(settings: Settings) -> ApiError:
    return ApiError(413, "too_many_files", f"Uploads are limited to {settings.max_files} files.")


async def receive(
    request: Request, settings: Settings
) -> tuple[str, list[tuple[str, bytes]], bool]:
    """Read the form: an optional name, (file name, content) pairs, and AI review or not."""
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
        raise ApiError(
            415, "unsupported_media_type", "Send files as multipart/form-data, in a field named files."
        )
    limit = settings.max_upload_bytes + OVERHEAD
    declared = request.headers.get("content-length", "")
    if declared.isdecimal() and int(declared[:20]) > limit:
        raise _too_large(settings)

    async def body() -> AsyncIterator[bytes]:
        received = 0
        async for chunk in request.stream():
            received += len(chunk)
            if received > limit:
                raise _too_large(settings)
            yield chunk

    parser = MultiPartParser(
        request.headers, body(), max_files=settings.max_files, max_fields=10
    )
    # Never write an upload to a temporary file on disk, which is the default
    # above 1 MB.
    parser.spool_max_size = 2 * limit
    try:
        form = await parser.parse()
    except MultiPartException as exc:
        if exc.message.startswith("Too many files"):
            raise _too_many(settings) from None
        raise ApiError(400, "invalid_form", "The upload form could not be read.") from None
    except KeyError:  # no boundary in the content type
        raise ApiError(400, "invalid_form", "The upload form could not be read.") from None
    try:
        given = form.get("name")
        name = clean(given).strip() if isinstance(given, str) else ""
        if len(name) > MAX_SCAN_NAME or any(ord(c) < 32 for c in name):
            message = f"The scan name must be one line of at most {MAX_SCAN_NAME} characters."
            raise ApiError(422, "invalid_name", message)
        asked = form.get("ai_review") or "false"
        if asked not in ("true", "false"):
            raise ApiError(422, "invalid_ai_review", "ai_review must be true or false.")
        items = [
            (item.filename or "", await item.read())
            for item in form.getlist("files") if isinstance(item, UploadFile)
        ]
    finally:
        await form.close()
    if sum(len(content) for _, content in items) > settings.max_upload_bytes:
        raise _too_large(settings)
    return name, items, asked == "true"


def unpack(name: str, items: list[tuple[str, bytes]], settings: Settings) -> Upload:
    """Check names, open zips and apply the limits."""
    named = [(safe_name(file), content) for file, content in items]
    named = [(file, content) for file, content in named if file and not is_system_file(file)]
    if not named:
        raise ApiError(422, "no_files", "Send at least one file, in a field named files.")
    upload = Upload(name or (named[0][0] if len(named) == 1 else f"{len(named)} files"))
    limit = SizeLimit(settings.max_unzipped_bytes)

    def add(file: str, content: bytes) -> None:
        if file in upload.files:
            raise ApiError(400, "duplicate_file", "Two files in the upload have the same name.")
        upload.files[file] = content
        if len(upload.files) > settings.max_files:
            raise _too_many(settings)

    for file, content in named:
        if not file.lower().endswith(".zip"):
            limit.add(len(content))
            add(file, content)
            continue
        # With several uploads, say which zip a file came from.
        prefix = f"{file}/" if len(named) > 1 else ""
        files, skipped, errors = read_zip(content, file, limit)
        for inner, data in files:
            add(prefix + inner, data)
        upload.skipped += [prefix + inner for inner in skipped]
        if not files and not errors:
            errors = [Issue("nothing_to_scan", file, None, "The zip has no .tf, .yaml, .yml or .json files.")]
        else:
            errors = [
                e if e.code == "bad_zip" else Issue(e.code, prefix + e.file, e.line, e.message)
                for e in errors
            ]
        upload.errors += errors
    for file in upload.skipped:
        if file.lower().endswith(".tfvars"):
            message = "Values in .tfvars files are not read. They may replace defaults used here."
            upload.warnings.append(Issue("tfvars_not_read", file, None, message))
    if len(upload.errors) + len(upload.files) > settings.max_files:
        raise _too_many(settings)
    return upload
