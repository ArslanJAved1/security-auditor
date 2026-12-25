"""Settings from a .env file.

The project's own .env may hold a real key, so no test starts the project's own
main.py. Each one runs a copy in a temporary folder, beside a made-up .env.
"""

import asyncio
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import fields

import pytest

from app.config import ROOT, Settings
from tests.fake_anthropic import fake_api

KEY = "sk-ant-made-up-key-for-tests"


def is_ours(name):
    return name.startswith(("AUDITOR_", "ANTHROPIC_"))


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    shutil.copy(ROOT / "main.py", folder)
    return folder


@pytest.fixture
def launch(project, monkeypatch, tmp_path):
    """Run main() up to the point where the server would start."""
    before = dict(os.environ)
    for name in filter(is_ours, before):
        del os.environ[name]
    (tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(tmp_path / "elsewhere")

    def run(text=None, **terminal):
        if text is not None:
            (project / ".env").write_bytes(text if isinstance(text, bytes) else text.encode())
        os.environ.update(terminal)
        spec = importlib.util.spec_from_file_location("main_copy", project / "main.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        started = []
        monkeypatch.setattr(module.uvicorn, "run", lambda *_a, **options: started.append(options))
        module.main()
        assert len(started) == 1
        return Settings.from_env()

    yield run
    os.environ.clear()
    os.environ.update(before)


def test_every_setting_and_the_key_can_come_from_the_file(launch):
    samples = {str: "text-{}", int: "77", bool: "on"}
    lines = [f"AUDITOR_{f.name.upper()}={samples[f.type].format(f.name)}" for f in fields(Settings)]
    settings = launch("\n".join([*lines, f"ANTHROPIC_API_KEY={KEY}"]))
    expected = {str: "text-{}", int: 77, bool: True}
    for f in fields(Settings):
        value = expected[f.type]
        assert getattr(settings, f.name) == (value.format(f.name) if f.type is str else value)
    assert os.environ["ANTHROPIC_API_KEY"] == KEY


def test_the_terminal_wins(launch):
    settings = launch(
        f"AUDITOR_PORT=9001\nAUDITOR_AI_REVIEW=on\nANTHROPIC_API_KEY={KEY}\n",
        AUDITOR_PORT="9002", AUDITOR_AI_REVIEW="off", ANTHROPIC_API_KEY="from-the-terminal",
    )
    assert settings.port == 9002 and settings.ai_review is False
    assert os.environ["ANTHROPIC_API_KEY"] == "from-the-terminal"


def test_empty_values_are_ignored(launch):
    settings = launch('ANTHROPIC_API_KEY=\nAUDITOR_PORT=""\nAUDITOR_HOST="  "\nAUDITOR_AI_REVIEW\n')
    assert settings == Settings()
    assert not list(filter(is_ours, os.environ))


def test_without_a_file_nothing_changes(launch, capsys):
    before = dict(os.environ)
    assert launch() == Settings() and not Settings().ai_review
    unchanged = dict(os.environ) == before  # not printed if it fails
    assert unchanged
    assert capsys.readouterr().out == "AI review: off\n"


def test_other_names_in_the_file_are_not_used(launch):
    launch("PYTHONPATH=/tmp/x\nANTHROPIC_BASE_URL=http://example.invalid\nAUDITOR_PORT=9001\n")
    assert os.environ.get("PYTHONPATH") != "/tmp/x" and "ANTHROPIC_BASE_URL" not in os.environ


def test_values_are_used_as_written(launch, monkeypatch):
    monkeypatch.setenv("HOME", "/home/somebody")
    settings = launch("AUDITOR_DATABASE_URL='sqlite:////tmp/${HOME}.db'  # a comment\n")
    assert settings.database_url == "sqlite:////tmp/${HOME}.db"


def test_a_file_saved_by_windows_notepad_works(launch):
    assert launch(b"\xef\xbb\xbfAUDITOR_PORT=9001\r\nAUDITOR_AI_REVIEW=on\r\n").port == 9001


def test_an_unreadable_file_is_explained_without_showing_it(launch):
    with pytest.raises(SystemExit) as stopped:
        launch(f"ANTHROPIC_API_KEY={KEY}".encode("utf-16"))
    assert ".env" in str(stopped.value) and "sk-ant" not in str(stopped.value)


@pytest.mark.parametrize("value, word", [("on", "on"), ("ON", "on"), ("off", "off"), ("true", "off")])
def test_one_line_says_whether_the_review_is_on(launch, capsys, value, word):
    launch(f"AUDITOR_AI_REVIEW={value}\nANTHROPIC_API_KEY={KEY}\n")
    shown = capsys.readouterr()
    assert shown.out == f"AI review: {word}\n" and shown.err == ""


def test_importing_never_opens_an_env_file():
    code = """
import os, sys
def hook(event, args):
    if event == "open" and isinstance(args[0], (str, bytes)) and os.fsdecode(args[0]).endswith(".env"):
        os._exit(3)
sys.addaudithook(hook)
import main, app.main, app.worker
"""
    env = {k: v for k, v in os.environ.items() if not is_ours(k)}
    assert subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env).returncode == 0


def test_the_scan_process_does_not_get_the_key(client, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", KEY)
    given = []
    real = asyncio.create_subprocess_exec

    async def spy(*args, **options):
        given.append(options.get("env") or dict(os.environ))
        return await real(*args, **options)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    files = [("files", ("a.tf", b'resource "aws_ebs_volume" "v" {}'))]
    assert client.post("/api/v1/scans", files=files).status_code == 201
    # Compared first, so a failure does not print the environment.
    leaked, usable = KEY in given[0].values(), "PATH" in given[0]
    assert len(given) == 1 and usable and not leaked


def test_a_real_start_from_another_folder(project, tmp_path):
    """The key reaches Anthropic's SDK, and nothing else."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    (project / ".env").write_text(
        f"AUDITOR_PORT={port}\nAUDITOR_DATABASE_URL=sqlite:///{tmp_path}/x.db\n"
        f"AUDITOR_AI_REVIEW=on\nANTHROPIC_API_KEY={KEY}\n"
    )
    with fake_api() as api, open(tmp_path / "log", "w") as log:
        env = {k: v for k, v in os.environ.items() if not is_ours(k)} | {
            "PYTHONPATH": str(ROOT), "HOME": str(tmp_path), "NO_PROXY": "127.0.0.1",
            "ANTHROPIC_BASE_URL": api.url, "ANTHROPIC_LOG": "debug",
        }
        process = subprocess.Popen(
            [sys.executable, str(project / "main.py")], cwd=tmp_path, env=env, stdout=log, stderr=log
        )
        try:
            url = f"http://127.0.0.1:{port}"
            for _ in range(100):
                try:
                    urllib.request.urlopen(f"{url}/health", timeout=1)
                    break
                except OSError:
                    time.sleep(0.1)
            shown = [urllib.request.urlopen(f"{url}/api/v1/ai-review").read()]
            assert json.loads(shown[0]) == {"available": True}
            body = (
                '--b\r\nContent-Disposition: form-data; name="ai_review"\r\n\r\ntrue\r\n'
                '--b\r\nContent-Disposition: form-data; name="files"; filename="a.tf"\r\n\r\n'
                'resource "aws_ebs_volume" "v" {}\r\n--b--\r\n'
            ).encode()
            request = urllib.request.Request(
                f"{url}/api/v1/scans", body, {"Content-Type": "multipart/form-data; boundary=b"}
            )
            shown.append(urllib.request.urlopen(request).read())
            scan = json.loads(shown[1])["id"]
            shown.append(urllib.request.urlopen(f"{url}/api/v1/scans/{scan}/ai-review").read())
            assert json.loads(shown[2])["status"] == "done"
        finally:
            process.terminate()
            process.wait(10)
    assert KEY in str(api.seen[0].headers)
    output = (tmp_path / "log").read_text()
    assert output.count("AI review: on\n") == 1
    stored = b"".join(p.read_bytes() for p in tmp_path.glob("x.db*"))
    assert KEY not in output and KEY.encode() not in stored + b"".join(shown)


def test_the_example_file():
    lines = (ROOT / ".env.example").read_text().splitlines()
    assert [line for line in lines if line and not line.startswith("#")] == [
        "AUDITOR_AI_REVIEW=on", "ANTHROPIC_API_KEY=",
    ]


@pytest.mark.skipif(not (ROOT / ".git").exists() or not shutil.which("git"), reason="not a Git folder")
@pytest.mark.parametrize("name, ignored", [(".env", True), (".env.example", False)])
def test_git_ignores_only_the_real_file(name, ignored):
    # Judges the name only: the file is not opened, and need not exist.
    result = subprocess.run(["git", "check-ignore", "-q", "--no-index", name], cwd=ROOT)
    assert result.returncode == (0 if ignored else 1)
