"""Reads zip files without trusting anything they say about themselves."""

import re
import stat
import struct
import zipfile
import zlib
from io import BytesIO

from app.core.resources import Issue
from app.core.values import clean
from app.errors import ApiError
from app.parsers import CLOUDFORMATION_SUFFIXES, TERRAFORM_SUFFIXES

SCANNED = TERRAFORM_SUFFIXES + CLOUDFORMATION_SUFFIXES
CHUNK = 64 * 1024
MAX_NAME = 500
DAMAGED = (
    zipfile.BadZipFile, zlib.error, struct.error, EOFError, OSError, ValueError,
    NotImplementedError, RuntimeError,
)


def safe_name(name: str) -> str:
    """A relative path that stays inside the upload, or an error."""
    path = name.replace("\\", "/")
    if any(ord(c) < 32 or ord(c) == 127 for c in path) or len(path) > MAX_NAME:
        raise ApiError(400, "invalid_filename", "A file name is too long or not plain text.")
    if path.startswith("/") or re.match(r"[A-Za-z]:", path):
        raise ApiError(400, "unsafe_path", "Absolute file paths are not allowed.")
    parts = path.split("/")
    if ".." in parts:
        raise ApiError(400, "unsafe_path", 'File paths containing ".." are not allowed.')
    return clean("/".join(p for p in parts if p not in ("", ".")))


def is_system_file(name: str) -> bool:
    parts = name.split("/")
    return "__MACOSX" in parts or parts[-1] == ".DS_Store"


class SizeLimit:
    """Counts bytes actually unzipped, across the whole upload."""

    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0

    def add(self, size: int) -> None:
        self.used += size
        if self.used > self.limit:
            megabytes = f"{self.limit / 1024 / 1024:g} MB"
            raise ApiError(
                413, "too_large_unzipped", f"The files are larger than {megabytes} unzipped."
            )


def _entries(archive: zipfile.ZipFile) -> list[tuple[str, zipfile.ZipInfo]]:
    """Every real file, after checking all entries, even ones that are not read."""
    entries = []
    for info in archive.infolist():
        # orig_filename: zipfile cuts the other one at a null byte.
        name = safe_name(info.orig_filename)
        kind = stat.S_IFMT(info.external_attr >> 16)
        if kind == stat.S_IFLNK:
            raise ApiError(400, "symlink", "Zip files containing symbolic links are not allowed.")
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ApiError(400, "special_file", "Zip files containing special files are not allowed.")
        if info.flag_bits & 0x1:
            raise ApiError(400, "encrypted_zip", "Encrypted zip files are not supported.")
        if not name or info.is_dir() or is_system_file(name):
            continue
        if name.lower().endswith(".zip"):
            raise ApiError(400, "nested_zip", "Zip files inside zip files are not allowed.")
        entries.append((name, info))
    return entries


def _read(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: SizeLimit) -> bytes:
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        # The others can turn one small read into a huge one.
        raise NotImplementedError
    chunks = []
    with archive.open(info) as source:
        while chunk := source.read(CHUNK):
            limit.add(len(chunk))
            chunks.append(chunk)
    return b"".join(chunks)


def read_zip(
    content: bytes, label: str, limit: SizeLimit
) -> tuple[list[tuple[str, bytes]], list[str], list[Issue]]:
    """Returns the files to scan, the names of files left out, and errors."""
    files: list[tuple[str, bytes]] = []
    skipped: list[str] = []
    errors: list[Issue] = []
    try:
        archive = zipfile.ZipFile(BytesIO(content))
        entries = _entries(archive)
    except DAMAGED:
        return [], [], [Issue("bad_zip", label, None, "The zip file is damaged or not a zip file.")]
    with archive:
        for name, info in entries:
            if not name.lower().endswith(SCANNED):
                skipped.append(name)
                continue
            try:
                data = _read(archive, info, limit)
            except DAMAGED:
                message = "This file could not be read from the zip."
                errors.append(Issue("bad_zip_entry", name, None, message))
                continue
            if data.startswith(b"PK\x03\x04"):
                raise ApiError(400, "nested_zip", "Zip files inside zip files are not allowed.")
            files.append((name, data))
    return files, skipped, errors
