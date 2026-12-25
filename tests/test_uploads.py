"""Milestone 4, requirements 2 and 3: zips and file names."""

import io
import stat
import struct
import zipfile

import pytest

from app.config import Settings
from app.errors import ApiError
from app.ingest.uploads import unpack
from tests.test_api import CLEAN, assert_error, post, saved

MB = 1024 * 1024


def make_zip(*entries, compression=zipfile.ZIP_DEFLATED) -> bytes:
    """entries: (name or ZipInfo, content)"""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression) as archive:
        for entry, content in entries:
            archive.writestr(entry, content)
    return out.getvalue()


def unzip(content: bytes, **settings):
    return unpack("", [("a.zip", content)], Settings(**settings))


def refused(content: bytes, **settings) -> tuple[int, str]:
    with pytest.raises(ApiError) as caught:
        unzip(content, **settings)
    return caught.value.status, caught.value.code


def special(name: str, mode: int) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = mode << 16
    return info


def set_sizes(content: bytes, size: int) -> bytes:
    """Change the unzipped size that the headers claim."""
    data = bytearray(content)
    struct.pack_into("<I", data, data.index(b"PK\x03\x04") + 22, size)
    struct.pack_into("<I", data, data.index(b"PK\x01\x02") + 24, size)
    return bytes(data)


def test_zip_is_scanned_with_its_folders(client):
    content = make_zip(("infra/main.tf", CLEAN), ("infra/", b""), ("README.md", b"x"))
    scan = post(client, ("a.zip", content)).json()
    assert (scan["file_count"], scan["band"], scan["note"]) == (1, "None", None)
    assert scan["skipped_files"] == ["README.md"]


def test_system_files_are_ignored():
    upload = unzip(make_zip(
        ("main.tf", CLEAN), ("__MACOSX/._main.tf", b"\0\1"), ("x/__MACOSX/a.tf", b"!"),
        (".DS_Store", b"x"), ("x/.DS_Store", b"x"),
    ))
    assert (list(upload.files), upload.skipped, upload.errors) == (["main.tf"], [], [])
    upload = unpack("", [("main.tf", CLEAN), (".DS_Store", b"x")], Settings())
    assert list(upload.files) == ["main.tf"]


@pytest.mark.parametrize(("name", "code"), [
    ("../evil.tf", "unsafe_path"), ("a/../../evil.tf", "unsafe_path"), ("a/..", "unsafe_path"),
    ("..\\evil.tf", "unsafe_path"), ("a\\..\\..\\evil.txt", "unsafe_path"),
    ("/etc/evil.tf", "unsafe_path"), ("\\evil.tf", "unsafe_path"), ("C:\\evil.tf", "unsafe_path"),
    ("c:evil.tf", "unsafe_path"), ("//host/evil.tf", "unsafe_path"),
    ("__MACOSX/../../evil", "unsafe_path"), ("a\nb.tf", "invalid_filename"),
    ("a" * 600 + ".tf", "invalid_filename"),
])
def test_unsafe_names(name, code):
    assert refused(make_zip(("ok.tf", CLEAN), (name, CLEAN))) == (400, code)
    with pytest.raises(ApiError) as caught:
        unpack("", [(name, CLEAN)], Settings())
    assert caught.value.code == code


def test_name_with_a_null_byte():
    content = make_zip(("evil.tfX.txt", CLEAN)).replace(b"evil.tfX.txt", b"evil.tf\0.txt")
    assert refused(content) == (400, "invalid_filename")


def test_names_that_only_look_unsafe():
    upload = unzip(make_zip(("a..b/x...tf", b""), ("./c.tf", b"")))
    assert list(upload.files) == ["a..b/x...tf", "c.tf"]


def test_links_and_special_files():
    link = special("link.tf", stat.S_IFLNK | 0o777)
    assert refused(make_zip(("ok.tf", CLEAN), (link, "/etc/passwd"))) == (400, "symlink")
    link = special("docs/link", stat.S_IFLNK | 0o777)
    assert refused(make_zip(("ok.tf", CLEAN), (link, "../x"))) == (400, "symlink")
    pipe = special("pipe.tf", stat.S_IFIFO | 0o644)
    assert refused(make_zip((pipe, b""))) == (400, "special_file")


def test_encrypted_zip():
    data = bytearray(make_zip(("a.tf", CLEAN)))
    data[data.index(b"PK\x03\x04") + 6] |= 1
    data[data.index(b"PK\x01\x02") + 8] |= 1
    assert refused(bytes(data)) == (400, "encrypted_zip")


def test_nested_zips():
    inner = make_zip(("a.tf", CLEAN))
    assert refused(make_zip(("ok.tf", CLEAN), ("x/Inner.ZIP", inner))) == (400, "nested_zip")
    assert refused(make_zip(("disguised.tf", inner))) == (400, "nested_zip")


def test_unsafe_zip_saves_nothing(client):
    content = make_zip(("ok.tf", CLEAN), ("../evil.tf", CLEAN))
    response = post(client, ("good.tf", CLEAN), ("a.zip", content))
    assert_error(response, 400, "unsafe_path")
    assert saved(client) == 0


# --- unzipped size ---


def test_zip_bomb(client):
    bomb = make_zip(("a.tf", b"#" * (100 * MB)))
    assert len(bomb) < MB
    assert_error(post(client, ("a.zip", bomb)), 413, "too_large_unzipped")
    assert saved(client) == 0


def test_size_is_added_up_over_files_and_zips():
    part = make_zip(("a.tf", b"#" * 600), ("b.tf", b"#" * 600))
    assert refused(part, max_unzipped_bytes=1199) == (413, "too_large_unzipped")
    assert len(unzip(part, max_unzipped_bytes=1200).files) == 2
    with pytest.raises(ApiError):
        unpack("", [("a.zip", part), ("b.zip", part)], Settings(max_unzipped_bytes=2000))


def test_the_size_in_the_header_is_not_believed():
    content = make_zip(("a.tf", CLEAN))
    # Claims 1 GB but is small: judged by what is really there.
    assert unzip(set_sizes(content, 2**30)).files == {"a.tf": CLEAN}
    # Claims 10 bytes but is 100 MB: never unpacked past the claim, and reported.
    bomb = set_sizes(make_zip(("a.tf", b"#" * (100 * MB)), ("b.tf", CLEAN)), 10)
    upload = unzip(bomb)
    assert list(upload.files) == ["b.tf"]
    assert [(e.code, e.file) for e in upload.errors] == [("bad_zip_entry", "a.tf")]


def test_reading_stops_at_the_limit(monkeypatch):
    read = []
    original = zipfile.ZipExtFile.read

    def counting(self, n=-1):
        data = original(self, n)
        read.append(len(data))
        return data

    monkeypatch.setattr(zipfile.ZipExtFile, "read", counting)
    refused(make_zip(("a.tf", b"#" * (100 * MB))))
    assert sum(read) <= 5 * MB + 64 * 1024


@pytest.mark.parametrize("compression", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_other_compression_is_reported_not_unpacked(compression):
    upload = unzip(make_zip(("a.tf", CLEAN), compression=compression))
    assert upload.files == {} and upload.errors[0].code == "bad_zip_entry"


# --- counts, damage and names ---


def test_file_count_in_zips():
    files = [(f"{i}.tf", CLEAN) for i in range(51)]
    assert refused(make_zip(*files)) == (413, "too_many_files")
    # Files that are not scanned do not count.
    upload = unzip(make_zip(*files[:50], *((f"{i}.md", b"") for i in range(100))))
    assert len(upload.files) == 50 and len(upload.skipped) == 100


def test_damaged_zip_beside_a_good_file(client):
    good = make_zip(("a.tf", CLEAN * 50))
    damaged = bytearray(good)
    damaged[45] ^= 0xFF
    scan = post(client, ("ok.tf", CLEAN), ("bad.zip", b"junk"), ("half.zip", bytes(damaged))).json()
    assert scan["file_count"] == 1
    assert {(e["code"], e["file"]) for e in scan["file_errors"]} == {
        ("bad_zip", "bad.zip"), ("bad_zip_entry", "half.zip/a.tf"),
    }


def test_same_name_in_two_zips_and_twice():
    part = make_zip(("main.tf", CLEAN))
    upload = unpack("", [("a.zip", part), ("b.zip", part)], Settings())
    assert list(upload.files) == ["a.zip/main.tf", "b.zip/main.tf"]
    with pytest.warns(UserWarning):
        twice = make_zip(("main.tf", CLEAN), ("main.tf", b""))
    assert refused(twice) == (400, "duplicate_file")
    assert refused(make_zip(("a.tf", b""), ("./a.tf", b""))) == (400, "duplicate_file")


def test_zip_with_nothing_to_scan(client):
    assert_error(post(client, ("a.zip", make_zip(("x.md", b"x")))), 422, "no_readable_files")
    assert_error(post(client, ("a.zip", make_zip())), 422, "no_readable_files")


def test_tfvars_give_a_warning(client):
    content = make_zip(("main.tf", CLEAN), ("prod.tfvars", b'x = "y"'))
    scan = post(client, ("a.zip", content)).json()
    assert [(w["code"], w["file"]) for w in scan["warnings"]] == [("tfvars_not_read", "prod.tfvars")]
    assert scan["band"] == "Unknown"
