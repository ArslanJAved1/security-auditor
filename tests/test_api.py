"""Milestone 4: the scan API. Scans here run in the real separate process."""

import asyncio
import io
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.database import Base
from app.main import create_app
from app.rules import RULES

SAMPLES = Path(__file__).parent.parent / "samples"
BUCKET = b'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
CLEAN = b'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'
MB = 1024 * 1024


def post(client, *files, name=None, **kwargs):
    return client.post(
        "/api/v1/scans",
        files=[("files", (file, content)) for file, content in files],
        data={"name": name} if name else None,
        **kwargs,
    )


def saved(client) -> int:
    return client.get("/api/v1/scans").json()["total"]


def assert_error(response, status, code):
    assert (response.status_code, response.json()["error"]["code"]) == (status, code)
    assert set(response.json()) == {"error"}
    assert set(response.json()["error"]) == {"code", "message", "details"}


# --- 1. endpoints ---


def sample_files(folder):
    return [(p.name, p.read_bytes()) for p in sorted((SAMPLES / folder).iterdir())]


def test_scan_life_cycle(client):
    created = post(client, *sample_files("terraform/insecure"), name="demo")
    assert created.status_code == 201
    scan = created.json()
    assert created.headers["location"] == f"/api/v1/scans/{scan['id']}"
    assert client.get(created.headers["location"]).json() == scan

    listed = client.get("/api/v1/scans").json()
    assert (listed["total"], listed["items"][0]["id"]) == (1, scan["id"])

    url = f"/api/v1/scans/{scan['id']}/findings"
    findings = client.get(url).json()
    assert findings["total"] == len(findings["items"]) == 18
    first = findings["items"][0]
    assert (first["rule_id"], first["file"], first["line"]) == ("GR-01", "companions.tf", 10)
    assert first["remediation"]

    assert client.delete(created.headers["location"]).status_code == 204
    assert_error(client.get(created.headers["location"]), 404, "scan_not_found")
    assert_error(client.get(url), 404, "scan_not_found")
    assert_error(client.delete(created.headers["location"]), 404, "scan_not_found")
    assert saved(client) == 0


def test_findings_filters(client):
    scan = post(client, *sample_files("cloudformation/insecure")).json()
    url = f"/api/v1/scans/{scan['id']}/findings"

    def ids(**params):
        return [f["rule_id"] for f in client.get(url, params=params).json()["items"]]

    assert ids(severity="High") == ["GR-06", "GR-08", "GR-12", "GR-27", "GR-28"]
    assert ids(severity=["Medium", "Low"]) == [
        "GR-09", "GR-10", "GR-17", "GR-23", "GR-29",
    ]
    assert ids(rule="GR-02") == ["GR-02", "GR-02"]
    assert ids(rule="GR-02", status="unknown") == ["GR-02"]
    assert ids(rule="GR-02", severity="Low") == []
    assert ids(limit=2, offset=1) == ["GR-02", "GR-02"]
    for bad in ({"severity": "huge"}, {"rule": "GR-99"}, {"limit": 0}, {"offset": -1}):
        assert_error(client.get(url, params=bad), 422, "validation_error")


def test_list_is_newest_first_and_paged(client):
    for name in ("one", "two", "three"):
        post(client, ("a.tf", CLEAN), name=name)
    page = client.get("/api/v1/scans", params={"limit": 2}).json()
    assert [s["name"] for s in page["items"]] == ["three", "two"]
    assert page["total"] == 3
    assert page["items"][0]["created_at"].endswith(("Z", "+00:00"))
    page = client.get("/api/v1/scans", params={"limit": 2, "offset": 2}).json()
    assert [s["name"] for s in page["items"]] == ["one"]


def test_rules(client):
    rules = client.get("/api/v1/rules").json()
    assert [r["id"] for r in rules] == [r.id for r in RULES]
    assert set(rules[0]) == {"id", "title", "severity", "rationale", "remediation"}
    assert f"against {len(RULES)} security rules" in client.get("/").text


def test_stats(client):
    empty = client.get("/api/v1/stats").json()
    assert (empty["total_scans"], empty["average_score"], empty["trend"]) == (0, None, [])
    post(client, ("a.tf", CLEAN), name="clean")
    post(client, *sample_files("terraform/insecure"), name="bad")
    stats = client.get("/api/v1/stats").json()
    assert (stats["total_scans"], stats["average_score"], stats["unknown_checks"]) == (2, 50.0, 1)
    assert stats["failed_findings"] == {"Critical": 6, "High": 5, "Medium": 4, "Low": 2}
    assert {r["rule_id"]: r["findings"] for r in stats["by_rule"]}["GR-02"] == 1
    assert [(t["name"], t["score"]) for t in stats["trend"]] == [("clean", 0), ("bad", 100)]


def test_openapi_describes_everything(client):
    paths = client.get("/openapi.json").json()["paths"]
    assert {(m.upper(), p) for p, item in paths.items() for m in item} == {
        ("POST", "/api/v1/scans"), ("GET", "/api/v1/scans"),
        ("GET", "/api/v1/scans/{scan_id}"), ("DELETE", "/api/v1/scans/{scan_id}"),
        ("GET", "/api/v1/scans/{scan_id}/findings"),
        ("GET", "/api/v1/scans/{scan_id}/ai-review"), ("GET", "/api/v1/ai-review"),
        ("GET", "/api/v1/rules"), ("GET", "/api/v1/stats"), ("GET", "/health"),
    }
    create = paths["/api/v1/scans"]["post"]
    form = create["requestBody"]["content"]["multipart/form-data"]["schema"]
    assert form["properties"]["files"]["type"] == "array"
    assert {"201", "400", "403", "413", "415", "422"} <= set(create["responses"])
    for item in paths.values():
        for operation in item.values():
            for status, response in operation["responses"].items():
                if status >= "400":
                    schema = response["content"]["application/json"]["schema"]
                    assert schema["$ref"].endswith("/ErrorResponse")


# --- 2. limits ---


def test_upload_size_limit(client):
    exact = b"# " + b"x" * (5 * MB - 3) + b"\n"
    assert post(client, ("a.tf", exact)).status_code == 201
    assert_error(post(client, ("a.tf", exact + b"\n")), 413, "upload_too_large")
    # The limit is for the whole upload.
    half = b"#" * (3 * MB)
    assert_error(post(client, ("a.tf", half), ("b.tf", half)), 413, "upload_too_large")
    assert saved(client) == 1


def test_upload_size_without_a_declared_length(client):
    """Chunked requests do not say how large they are."""
    sent = 0

    def body():
        nonlocal sent
        yield b'--x\r\nContent-Disposition: form-data; name="files"; filename="a.tf"\r\n\r\n'
        for _ in range(100):
            sent += 1
            yield b"#" * MB

    response = client.post(
        "/api/v1/scans", content=body(), headers={"content-type": "multipart/form-data; boundary=x"}
    )
    assert_error(response, 413, "upload_too_large")


def test_file_count_limit(client):
    assert post(client, *((f"{i}.tf", CLEAN) for i in range(50))).json()["file_count"] == 50
    assert_error(post(client, *((f"{i}.tf", CLEAN) for i in range(51))), 413, "too_many_files")
    assert saved(client) == 1


# --- 4. bad files ---


def test_bad_files_are_listed_and_the_rest_scanned(client):
    scan = post(client, ("ok.tf", CLEAN), ("bad.tf", b"x = 1\n!!\n"), ("note.txt", b"hi")).json()
    assert scan["file_count"] == scan["resource_count"] == 1
    assert [(e["file"], e["line"], e["code"]) for e in scan["file_errors"]] == [
        ("note.txt", None, "unsupported_format"), ("bad.tf", 2, "syntax_error"),
    ]
    assert (scan["score"], scan["band"], scan["note"]) == (0, "Unknown", "Incomplete: 2 errors")


@pytest.mark.parametrize("files", [
    [("bad.tf", b"!!")],
    [("a.yaml", b"kind: Pod\n"), ("b.json", b"{")],
    [("notes.txt", b"hello")],
    [("a.zip", b"not a zip")],
    [("a.tf", b"\xff\xfe\x00")],
])
def test_nothing_readable_saves_nothing(client, files):
    response = post(client, *files)
    assert_error(response, 422, "no_readable_files")
    assert [d["file"] for d in response.json()["error"]["details"]] == [f for f, _ in files]
    assert saved(client) == 0


def test_requests_that_are_not_uploads(client):
    url = "/api/v1/scans"
    assert_error(client.post(url), 415, "unsupported_media_type")
    assert_error(client.post(url, json={"files": []}), 415, "unsupported_media_type")
    assert_error(client.post(url, files={"other": ("a.tf", CLEAN)}), 422, "no_files")
    assert_error(client.post(url, data={"files": "text"}, files={"x": ("a", b"")}), 422, "no_files")
    for kind in ("multipart/form-data", "multipart/form-data; boundary=x"):
        response = client.post(url, content=b"nonsense", headers={"content-type": kind})
        assert response.status_code in (400, 422) and "error" in response.json()
    assert_error(post(client, ("a.tf", CLEAN), name="x" * 201), 422, "invalid_name")


# --- 5. long scans ---


def make_app(tmp_path, **settings):
    return create_app(Settings(database_url=f"sqlite:///{tmp_path / 'x.db'}", **settings))


def test_a_long_scan_does_not_block_other_requests(tmp_path):
    app = make_app(tmp_path)
    Base.metadata.create_all(app.state.engine)
    slow = b"".join(b'resource "aws_s3_bucket" "b%d" {\n  bucket = "x"\n}\n' % i for i in range(6000))

    async def run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://localhost", timeout=60) as c:
            started = time.perf_counter()
            scan = asyncio.create_task(c.post("/api/v1/scans", files={"files": ("a.tf", slow)}))
            await asyncio.sleep(0.2)
            delays = []
            while not scan.done():
                before = time.perf_counter()
                assert (await c.get("/api/v1/scans")).status_code == 200
                delays.append(time.perf_counter() - before)
                await asyncio.sleep(0.02)
            return (await scan).status_code, time.perf_counter() - started, delays

    status, total, delays = asyncio.run(run())
    assert status == 201
    assert total > 1 and len(delays) > 10
    # Generous for a busy machine; blocking would take as long as the scan.
    assert sorted(delays)[len(delays) // 2] < 0.1 and max(delays) < total / 2


@pytest.mark.parametrize(("settings", "code"), [
    ({"max_scan_seconds": 0.01}, "too_slow"),
    ({"max_scan_memory_bytes": 40 * MB}, "too_complex"),
])
def test_scans_that_need_too_much_are_stopped(tmp_path, settings, code):
    with TestClient(make_app(tmp_path, **settings), base_url="http://localhost") as client:
        assert_error(post(client, ("a.tf", BUCKET * 200)), 422, code)
        assert saved(client) == 0


# --- 6. other websites ---


@pytest.mark.parametrize("headers", [
    {"origin": "https://evil.example"}, {"origin": "null"}, {"origin": "http://localhost:9999"},
    {"origin": "http://localhost.evil.example"}, {"origin": ""}, {"sec-fetch-site": "cross-site"},
    {"sec-fetch-site": "same-site"},
])
def test_other_websites_cannot_change_anything(client, headers):
    scan = post(client, ("a.tf", CLEAN)).json()
    assert_error(post(client, ("a.tf", CLEAN), headers=headers), 403, "cross_origin")
    assert_error(client.delete(f"/api/v1/scans/{scan['id']}", headers=headers), 403, "cross_origin")
    assert saved(client) == 1
    assert client.get("/api/v1/scans", headers=headers).status_code == 200


def test_the_dashboard_and_tools_can(client):
    assert post(client, ("a.tf", CLEAN)).status_code == 201  # no Origin, like curl
    same = {"origin": "http://localhost", "sec-fetch-site": "same-origin"}
    assert post(client, ("a.tf", CLEAN), headers=same).status_code == 201
    same = {"origin": "http://127.0.0.1:8000", "host": "127.0.0.1:8000"}
    assert post(client, ("a.tf", CLEAN), headers=same).status_code == 201


def test_a_domain_pointed_at_this_machine_is_refused(client):
    """DNS rebinding: Origin and Host agree, but the host is not ours."""
    headers = {"origin": "http://evil.example:8000", "host": "evil.example:8000"}
    assert_error(post(client, ("a.tf", CLEAN), headers=headers), 400, "unknown_host")
    assert_error(client.get("/api/v1/scans", headers=headers), 400, "unknown_host")


# --- 7. what a scan returns ---


def test_scan_result(client):
    files = [*sample_files("terraform/insecure"), ("broken.tf", b"x = \n")]
    scan = post(client, *files, name="demo").json()
    assert (scan["name"], scan["score"], scan["total_points"], scan["band"]) == (
        "demo", 100, 257, "Critical",
    )
    assert scan["breakdown"] == [
        {"severity": "Critical", "findings": 6, "points_each": 25, "points": 150},
        {"severity": "High", "findings": 5, "points_each": 15, "points": 75},
        {"severity": "Medium", "findings": 4, "points_each": 7, "points": 28},
        {"severity": "Low", "findings": 2, "points_each": 2, "points": 4},
    ]
    assert scan["note"] == "Incomplete: 1 unknown check, 1 part not followed, 1 error"
    assert [(w["code"], w["file"], w["line"]) for w in scan["warnings"]] == [
        ("module_not_followed", "main.tf", 58)
    ]
    assert [(e["file"], e["line"]) for e in scan["file_errors"]] == [("broken.tf", 1)]


def test_default_names(client):
    assert post(client, ("a.tf", CLEAN)).json()["name"] == "a.tf"
    assert post(client, ("a.tf", CLEAN), ("b.tf", CLEAN)).json()["name"] == "2 files"


# --- 8. uploaded source ---

CANARY = "Zq7Xw9Kp2Lm4Vt"


def test_source_is_never_stored_or_shown(tmp_path, caplog, monkeypatch):
    def no_disk(*_args, **_kwargs):
        raise AssertionError("an upload was written to disk")

    monkeypatch.setattr("tempfile.TemporaryFile", no_disk)
    caplog.set_level("DEBUG")
    padding = b"# " + b"x" * (2 * MB) + b"\n"  # large enough to be written to disk by default
    source = (
        f'# {CANARY}\nresource "aws_db_instance" "d" {{\n  password = "{CANARY}"\n'
        f'  engine = "{CANARY}"\n}}\n'
    ).encode()
    shown = ""
    with TestClient(make_app(tmp_path), base_url="http://localhost") as client:
        for files in (
            [("a.tf", padding + source)],
            [("a.tf", source), ("bad.tf", f'"{CANARY}" {CANARY} !!'.encode())],
            [("bad.json", f'{{"{CANARY}": {CANARY}}}'.encode())],
            [("bad.yaml", f"a: [{CANARY}\nb: '{CANARY}".encode())],
            [("bad.zip", b"PK\x03\x04" + CANARY.encode())],
        ):
            response = post(client, *files)
            shown += response.text
            if response.status_code == 201:
                shown += client.get(response.headers["location"] + "/findings").text
        assert saved(client) == 2
        # Nor when something unexpected breaks.
        def crash(*_args, **_kwargs):
            raise RuntimeError(CANARY)

        monkeypatch.setattr("app.api.scans.unpack", crash)
        with TestClient(
            client.app, base_url="http://localhost", raise_server_exceptions=False
        ) as second:
            response = post(second, ("a.tf", source))
        assert_error(response, 500, "internal_error")
        shown += response.text

    stored = b"".join(p.read_bytes() for p in tmp_path.iterdir())
    assert b"aws_db_instance.d" in stored and "[redacted]" in shown
    for start in range(len(CANARY) - 3):
        piece = CANARY[start : start + 4]
        assert piece not in shown and piece not in caplog.text and piece.encode() not in stored
    assert b"xxxx" not in stored


def test_worker_reports_failures_without_details(monkeypatch, capsys):
    import json
    import pickle
    from types import SimpleNamespace

    from app import worker

    def crash(*_args):
        raise ValueError(CANARY)

    job = pickle.dumps({"files": {}, "warnings": [], "errors": [], "memory": 0})
    monkeypatch.setattr(worker, "audit", crash)
    monkeypatch.setattr(worker, "_limit_memory", lambda _size: None)
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(job)))
    worker.main()
    output = capsys.readouterr().out
    assert json.loads(output) == {"failure": "internal", "log": ["Scan failed: ValueError"]}
