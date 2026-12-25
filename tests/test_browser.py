"""The dashboard in a real browser, against a real server.

Needs Playwright and Chrome or Chromium; skipped without them. Every request
that is not to the test server is blocked, so these also prove it works offline.
"""

import os
import re
import shutil
import socket
import subprocess
import sys
import textwrap
import time
import urllib.request
import zipfile
from pathlib import Path

import pytest

playwright = pytest.importorskip("playwright.sync_api")
from playwright.sync_api import Error, expect, sync_playwright  # noqa: E402

from tests.fake_anthropic import answer, fake_api  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
HOSTILE = '<img src=x onerror="window.pwned=1"><script>window.pwned=1</script>'
CLEAN = b'resource "aws_ebs_volume" "v" {\n  encrypted = true\n}\n'
UNKNOWN = b'variable "k" {}\nresource "aws_ebs_volume" "v" {\n  encrypted = var.k\n}\n'


def volumes(count, encrypted="false"):
    return "".join(f'resource "aws_ebs_volume" "v{i}" {{\n  encrypted = {encrypted}\n}}\n' for i in range(count)).encode()


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        for options in ({}, {"channel": "chrome"}):
            try:
                found = p.chromium.launch(**options)
                break
            except Error:
                continue
        else:
            pytest.skip("no Chrome or Chromium")
        yield found
        found.close()


@pytest.fixture
def ai_env(tmp_path, request):
    """Settings that point the real SDK at a fake API on this computer."""
    options = request.node.get_closest_marker("ai").kwargs
    with fake_api(**options) as api:
        request.node.ai_requests = api.seen
        yield {
            "ANTHROPIC_BASE_URL": api.url, "ANTHROPIC_API_KEY": "fake", "HOME": str(tmp_path),
            "NO_PROXY": "127.0.0.1",
        }


@pytest.fixture
def server(tmp_path, request):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = os.environ | {"AUDITOR_PORT": str(port), "AUDITOR_DATABASE_URL": f"sqlite:///{tmp_path}/ui.db"}
    env.pop("AUDITOR_AI_REVIEW", None)
    if request.node.get_closest_marker("ai"):
        env |= {"AUDITOR_AI_REVIEW": "on"} | request.getfixturevalue("ai_env")
    # A copy, because main.py reads the .env beside it: never the project's own.
    folder = tmp_path / "project"
    folder.mkdir()
    shutil.copy(ROOT / "main.py", folder)
    env["PYTHONPATH"] = str(ROOT)
    if request.node.get_closest_marker("dotenv"):
        names = ("AUDITOR_AI_REVIEW", "ANTHROPIC_API_KEY")
        (folder / ".env").write_text("".join(f"{name}={env.pop(name)}\n" for name in names))
    process = subprocess.Popen([sys.executable, "main.py"], cwd=folder, env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"{url}/health", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.fail("the server did not start")
        yield url
    finally:
        process.terminate()
        process.wait(10)


@pytest.fixture
def page(browser, server):
    context = browser.new_context(viewport={"width": 1280, "height": 900}, base_url=server)
    page = context.new_page()
    page.outside, page.problems = [], []

    def route(r):
        if r.request.url.startswith(server):
            r.continue_()
        else:
            page.outside.append(r.request.url)
            r.abort()

    context.route("**/*", route)
    page.on("pageerror", lambda e: page.problems.append(str(e)))
    page.on("console", lambda m: page.problems.append(m.text) if m.type == "error" else None)
    page.goto("/")
    yield page
    problems = [p for p in page.problems if "Failed to load resource" not in p]
    outside = page.outside
    context.close()
    assert not outside
    assert not problems


def scan(page, *files, label=None):
    """Upload (name, bytes) pairs or paths, and wait for the result."""
    if isinstance(files[0], tuple):
        files = [{"name": n, "mimeType": "text/plain", "buffer": b} for n, b in files]
    page.locator("#files").set_input_files(list(files))
    if label:
        page.get_by_label("Label (optional)").fill(label)
    before = page.url
    page.get_by_role("button", name="Scan files").click()
    page.wait_for_function("before => location.href !== before", arg=before)
    expect(page.locator("#progress")).to_be_hidden()


def insecure():
    return sorted((SAMPLES / "terraform/insecure").glob("*.tf"))


# --- empty state and upload ---

def test_empty_state(page):
    expect(page.get_by_role("heading", name="No scans yet")).to_be_visible()
    expect(page.locator("#result")).to_be_hidden()
    expect(page.locator("#past")).to_be_hidden()


def test_choosing_files_and_label(page):
    scan(page, *insecure(), label="Production")
    expect(page.locator("#scan-name")).to_have_text("Production")
    expect(page.locator("#scan-name")).to_be_focused()
    expect(page.locator("#empty")).to_be_hidden()
    expect(page.locator("#chosen li")).to_have_count(0)


def test_drag_and_drop_adds_files_that_can_be_removed(page):
    data = page.evaluate_handle("""() => {
        const d = new DataTransfer();
        d.items.add(new File(['a = 1'], 'one.tf')); d.items.add(new File(['b = 1'], 'two.tf'));
        return d; }""")
    page.locator("#drop").dispatch_event("dragover", {"dataTransfer": data})
    expect(page.locator("#drop")).to_have_class("drop over")
    page.locator("#drop").dispatch_event("drop", {"dataTransfer": data})
    expect(page.locator("#drop")).to_have_class("drop")
    expect(page.locator("#chosen li")).to_have_count(2)
    page.get_by_role("button", name="Remove one.tf").click()
    expect(page.locator("#chosen li")).to_have_text(["two.tf (5 B)Remove"])


def test_progress_is_shown_while_scanning(page):
    page.locator("#files").set_input_files({"name": "big.tf", "mimeType": "text/plain", "buffer": volumes(8000, "true")})
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#progress-text")).to_contain_text("Scanning…")
    expect(page.locator("#bar")).to_be_visible()
    expect(page.locator("#start")).to_be_disabled()
    expect(page.locator("#progress")).to_be_hidden(timeout=30_000)
    expect(page.locator("#start")).to_be_enabled()
    expect(page.locator("#live")).to_contain_text("Scan finished")


def test_api_errors_are_shown_and_files_are_kept(page):
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text("Choose at least one file")
    page.locator("#files").set_input_files({"name": "bad.tf", "mimeType": "text/plain", "buffer": b"!!\n"})
    page.get_by_role("button", name="Scan files").click()
    error = page.locator("#upload-error")
    expect(error).to_contain_text("None of the files could be read.")
    expect(error).to_contain_text("bad.tf, line 1: Invalid Terraform syntax.")
    expect(page.locator("#chosen li")).to_have_count(1)
    expect(page.locator("#past")).to_be_hidden()


def test_corrected_file_replaces_the_one_with_the_same_name(page):
    def choose(*files):
        page.locator("#files").set_input_files(
            [{"name": n, "mimeType": "text/plain", "buffer": b} for n, b in files])

    names = page.locator("#chosen li .text")
    choose(("main.tf", b"!!\n"), ("other.tf", b"!!\n"))
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text("None of the files could be read.")
    choose(("main.tf", CLEAN))
    expect(names).to_have_text([f"main.tf ({len(CLEAN)} B)", "other.tf (3 B)"])
    page.get_by_role("button", name="Remove other.tf").click()
    page.get_by_role("button", name="Scan files").click()
    # the corrected contents were sent, not the old ones
    expect(page.locator("#band")).to_contain_text("No failures found")
    expect(page.locator("#upload-error")).to_be_hidden()


def test_dropped_file_replaces_the_one_with_the_same_name(page):
    page.locator("#files").set_input_files({"name": "main.tf", "mimeType": "text/plain", "buffer": b"!!\n"})
    data = page.evaluate_handle("""() => {
        const d = new DataTransfer(); d.items.add(new File(['a = 1'], 'main.tf')); return d; }""")
    page.locator("#drop").dispatch_event("drop", {"dataTransfer": data})
    expect(page.locator("#chosen li .text")).to_have_text(["main.tf (5 B)"])


def test_two_new_files_with_one_name_are_not_dropped_silently(page):
    data = page.evaluate_handle("""() => {
        const d = new DataTransfer();
        d.items.add(new File(['a = 1'], 'main.tf')); d.items.add(new File(['bb = 1'], 'main.tf'));
        return d; }""")
    page.locator("#drop").dispatch_event("drop", {"dataTransfer": data})
    expect(page.locator("#chosen li .text")).to_have_text(["main.tf (5 B)", "main.tf (6 B)"])
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text("same name")


def test_too_large_and_too_many_are_refused_clearly(page):
    page.locator("#files").set_input_files({"name": "a.tf", "mimeType": "text/plain", "buffer": b"#" * (5 * 1024 * 1024 + 1)})
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text("limited to 5 MB")
    page.get_by_role("button", name="Remove a.tf").click()
    page.locator("#files").set_input_files([{"name": f"{i}.tf", "mimeType": "text/plain", "buffer": CLEAN} for i in range(51)])
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text("limited to 50 files")


def test_unreachable_server_is_explained(page):
    page.route("**/api/v1/scans", lambda r: r.abort())
    page.locator("#files").set_input_files({"name": "a.tf", "mimeType": "text/plain", "buffer": CLEAN})
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text("could not be reached")


# --- score ---

def test_score_total_and_breakdown_match_the_api(page):
    scan(page, *insecure())
    data = page.request.get("/api/v1/scans/" + page.url.split("=")[1]).json()
    assert data["total_points"] > 100
    expect(page.locator("#gauge-score")).to_have_text("100")
    expect(page.locator("#band")).to_contain_text("Critical risk")
    expect(page.locator("#points")).to_have_text(f"{data['total_points']} points before the cap of 100")
    expect(page.locator("#note")).to_be_visible()
    expect(page.locator("#note")).to_contain_text(data["note"])
    rows = page.locator("#breakdown tr")
    for i, line in enumerate(data["breakdown"]):
        cells = rows.nth(i).locator("td").all_inner_texts()
        assert cells == [str(line["findings"]), str(line["points_each"]), str(line["points"])]
        expect(rows.nth(i).locator("th")).to_contain_text(line["severity"])
    expect(page.locator("#breakdown-total")).to_contain_text(str(data["total_points"]))


GREEN = "rgb(10, 172, 35)"


def painted(page):
    return page.evaluate("""() => [...document.querySelectorAll('.score *')].flatMap((e) => {
        const s = getComputedStyle(e); return [s.stroke, s.color, s.fill, s.backgroundColor, s.borderTopColor]; })""")


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_unknown_never_looks_safe(page, scheme):
    page.emulate_media(color_scheme=scheme)
    scan(page, ("u.tf", UNKNOWN))
    expect(page.locator("#band")).to_contain_text("Unknown risk")
    expect(page.locator("#note")).to_be_visible()
    expect(page.locator("#note")).to_contain_text("Incomplete")
    expect(page.locator("#note")).to_contain_text("not a clean result")
    expect(page.locator("#gauge")).to_have_class("is-unknown")
    assert GREEN not in painted(page)
    assert "✓" not in page.locator(".score").inner_text()
    history = page.locator("#history tr").first
    expect(history).to_contain_text("Unknown risk")
    assert "✓" not in history.inner_text()
    # and the check above can tell: a clean scan does use the green
    scan(page, ("c.tf", CLEAN))
    expect(page.locator("#band")).to_contain_text("No failures found")
    assert GREEN in painted(page)


# --- charts and history ---

def test_charts_show_the_real_numbers(page):
    scan(page, ("c.tf", CLEAN))
    scan(page, *insecure())
    chart = page.evaluate("Chart.getChart('severity-chart').data")
    data = page.request.get("/api/v1/scans/" + page.url.split("=")[1]).json()
    assert chart["datasets"][0]["data"] == [b["findings"] for b in data["breakdown"]] + [data["unknown_checks"]]
    assert page.evaluate("Chart.getChart('trend-chart').data.datasets[0].data") == [0, 100]
    expect(page.locator("#trend-chart")).to_have_attribute("aria-label", re.compile("0, 100"))
    drawn = """id => { const c = document.getElementById(id);
        return c.getContext('2d').getImageData(0, 0, c.width, c.height).data.some((v) => v) }"""
    assert page.evaluate(drawn, "severity-chart") and page.evaluate(drawn, "trend-chart")


def test_past_scan_can_be_opened_and_linked(page):
    scan(page, ("one.tf", CLEAN), label="First")
    scan(page, ("two.tf", CLEAN), label="Second")
    page.get_by_role("button", name=re.compile("Open First")).click()
    expect(page.locator("#scan-name")).to_have_text("First")
    expect(page.locator("#history tr[aria-current]")).to_contain_text("First")
    page.reload()
    expect(page.locator("#scan-name")).to_have_text("First")
    page.go_back()
    expect(page.locator("#scan-name")).to_have_text("Second")


def test_delete_needs_confirmation(page):
    scan(page, ("one.tf", CLEAN), label="First")
    delete = page.get_by_role("button", name=re.compile("Delete First"))
    dialog = page.get_by_role("dialog")
    delete.click()
    expect(dialog).to_contain_text("“First”")
    expect(page.locator("#confirm-no")).to_be_focused()
    page.keyboard.press("Escape")
    expect(dialog).to_be_hidden()
    expect(page.locator("#history tr")).to_have_count(1)
    expect(delete).to_be_focused()
    delete.click()
    page.get_by_role("button", name="Delete scan").click()
    expect(page.get_by_role("heading", name="No scans yet")).to_be_visible()
    expect(page.locator("#result")).to_be_hidden()
    assert page.request.get("/api/v1/scans").json()["total"] == 0


def test_deleted_scan_link_is_explained(page, server):
    scan(page, ("one.tf", CLEAN))
    page.goto("about:blank")
    page.goto(f"{server}/#scan=00000000-0000-0000-0000-000000000000")
    expect(page.locator("#page-error")).to_contain_text("no longer exists")


# --- findings ---

def test_findings_table_has_every_column(page):
    scan(page, *insecure())
    data = page.request.get("/api/v1/scans/" + page.url.split("=")[1] + "/findings?limit=50").json()
    assert data["total"] > 5
    expect(page.locator("#findings tr")).to_have_count(len(data["items"]))
    assert page.locator("#findings-table thead th").all_inner_texts() == [
        "Severity", "Status", "Rule", "File", "Line", "Resource", "Evidence", "Fix"]
    for row, f in zip(page.locator("#findings tr").all(), data["items"]):
        cells = row.locator("td").all_inner_texts()
        assert f["severity"] in cells[0]
        assert {"fail": "Failed", "unknown": "Unknown"}[f["status"]] in cells[1]
        assert f["rule_id"] in cells[2] and f["title"] in cells[2]
        assert cells[3] == f["file"] and cells[4] == str(f["line"]) and cells[5] == f["resource"]
        assert f["evidence"] in cells[6] and cells[7] == f["remediation"]


def test_findings_fit_a_laptop_screen(page):
    scan(page, *insecure())
    assert page.locator("#findings-table").evaluate("e => e.offsetWidth <= e.parentElement.clientWidth")


def test_filters(page):
    scan(page, *insecure())
    scan_id = page.url.split("=")[1]
    count = page.locator("#findings-count")
    for label, value, query in (("Severity", "High", "severity=High"), ("Rule", "GR-08", "rule=GR-08"),
                                ("Status", "unknown", "status=unknown")):
        page.get_by_label(label, exact=True).select_option(value)
        total = page.request.get(f"/api/v1/scans/{scan_id}/findings?{query}").json()["total"]
        assert total
        expect(count).to_contain_text(f"of {total} matching")
        page.get_by_role("button", name="Clear filters").click()
        expect(count).not_to_contain_text("matching")
    page.get_by_label("Severity", exact=True).select_option("Low")
    page.get_by_label("Rule", exact=True).select_option("GR-01")
    expect(count).to_have_text("No findings match these filters.")


def test_long_lists_can_be_fully_viewed(page):
    scan(page, ("many.tf", volumes(120)))
    seen = []
    for number in (1, 2, 3):
        expect(page.locator("#findings-pages")).to_contain_text(f"Page {number} of 3")
        seen += page.locator("#findings td[data-label=Resource]").all_inner_texts()
        if number < 3:
            page.locator("#findings-pages").get_by_role("button", name="Next").click()
    assert len(seen) == len(set(seen)) == 120
    expect(page.locator("#findings-count")).to_have_text("Showing 101 to 120 of 120 findings")


def test_long_warning_and_history_lists(page):
    modules = "".join(f'module "m{i}" {{\n  source = "./m{i}"\n}}\n' for i in range(130)).encode()
    scan(page, ("m.tf", modules + CLEAN))
    items = page.locator("#issue-groups li")
    expect(items).to_have_count(100)
    page.get_by_role("button", name="Show more (30 left)").click()
    expect(items).to_have_count(130)
    for _ in range(21):
        page.request.post("/api/v1/scans", multipart={"files": {"name": "a.tf", "mimeType": "text/plain", "buffer": CLEAN}})
    page.reload()
    expect(page.locator("#history tr")).to_have_count(20)
    page.locator("#history-pages").get_by_role("button", name="Next").click()
    expect(page.locator("#history tr")).to_have_count(2)


def test_warnings_errors_and_skipped_files(page, tmp_path):
    import zipfile

    with zipfile.ZipFile(tmp_path / "repo.zip", "w") as z:
        for name, body in (("ok.tf", CLEAN), ("broken.tf", b"!!\n"), ("README.md", b"x"), ("prod.tfvars", b"a = 1")):
            z.writestr(name, body)
    scan(page, tmp_path / "repo.zip")
    issues = page.locator("#issues")
    expect(issues).to_contain_text("Warnings (1)")
    expect(issues).to_contain_text("prod.tfvars")
    expect(issues).to_contain_text("File errors (1)")
    expect(issues).to_contain_text("broken.tf, line 1: Invalid Terraform syntax.")
    expect(issues).to_contain_text("README.md")
    scan(page, ("c.tf", CLEAN))
    expect(issues).to_be_hidden()


# --- hostile text ---

def test_html_in_label_file_name_and_contents_stays_text(page):
    name = "<img src=x onerror=window.pwned=1>.tf"
    body = (
        b'resource "aws_db_instance" "<img src=x onerror=window.pwned=1>" {\n  storage_encrypted = false\n}\n'
        b'module "<b>m</b>" {\n  source = "./x"\n}\n'
    )
    before = page.evaluate("document.querySelectorAll('img, script, b').length")
    scan(page, (name, body), ("<svg onload=window.pwned=1>.tf", b"!!\n"), label=HOSTILE)
    expect(page.locator("#scan-name")).to_have_text(HOSTILE)
    expect(page.locator("#history tr td").first).to_have_text(HOSTILE)
    expect(page.locator("#findings td[data-label=File]").first).to_have_text(name)
    expect(page.locator("#findings td[data-label=Resource]").first).to_contain_text("<img src=x")
    expect(page.locator("#issues")).to_contain_text("<svg onload=window.pwned=1>.tf")
    page.get_by_role("button", name=re.compile("^Delete <img")).click()
    expect(page.get_by_role("dialog")).to_contain_text(HOSTILE)
    page.get_by_role("button", name="Keep it").click()
    page.locator("#files").set_input_files({"name": name, "mimeType": "text/plain", "buffer": b"!!"})
    page.get_by_role("button", name="Scan files").click()
    expect(page.locator("#upload-error")).to_contain_text(name)
    assert page.evaluate("document.querySelectorAll('img, script, b').length") == before
    assert page.evaluate("window.pwned") is None


def test_browser_blocks_inline_scripts(page):
    page.evaluate("""() => { const s = document.createElement('script');
        s.textContent = 'window.pwned = 1'; document.body.append(s);
        const d = document.createElement('div'); d.innerHTML = '<img src=x onerror="window.pwned=1">';
        document.body.append(d); }""")
    page.wait_for_timeout(300)
    assert page.evaluate("window.pwned") is None
    assert any("Content Security Policy" in p for p in page.problems)
    page.problems.clear()


# --- small screens, keyboard, color ---

def test_phone_screen_has_no_sideways_scroll(page):
    page.set_viewport_size({"width": 360, "height": 740})
    scan(page, *insecure(), label="x" * 200)
    assert page.evaluate("document.documentElement.scrollWidth") <= 360
    for wrap in page.locator(".table-wrap").all():
        assert wrap.evaluate("e => e.scrollWidth <= e.clientWidth")
    # each value is on its own line, using most of the width
    boxes = [td.bounding_box() for td in page.locator("#findings tr").first.locator("td").all()]
    assert all(a["y"] + a["height"] <= b["y"] + 1 for a, b in zip(boxes, boxes[1:]))
    assert all(b["width"] > 250 for b in boxes)
    label = page.locator("#findings td").first.evaluate("e => getComputedStyle(e, '::before').content")
    assert "Severity" in label
    expect(page.locator("#findings tr").first).to_contain_text("GR-")


@pytest.mark.parametrize("width", [1280, 360])
def test_all_rules_fit_the_screen(page, tmp_path, width):
    from app.rules import RULES
    from tests import test_rules, test_rules_11_to_20, test_rules_21_to_30

    failing = {}
    for cases in (test_rules, test_rules_11_to_20, test_rules_21_to_30):
        for rule, source, expected in cases.TERRAFORM:
            if expected == "fail":
                failing.setdefault(rule, source)
    archive = tmp_path / "all.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for rule, source in failing.items():
            z.writestr(f"{rule}/main.tf", textwrap.dedent(source))

    page.set_viewport_size({"width": width, "height": 900})
    scan(page, archive)
    choices = page.locator("#f-rule option").all_inner_texts()
    assert choices == ["All rules", *(f"{r.id} {r.title}" for r in RULES)]
    assert page.locator("#f-rule").evaluate("e => e.getBoundingClientRect().right <= innerWidth")
    seen = set()
    while True:
        assert page.evaluate("document.documentElement.scrollWidth") <= width
        for wrap in page.locator(".table-wrap").all():
            assert wrap.evaluate("e => e.scrollWidth <= e.clientWidth")
        seen |= set(page.locator("#findings td[data-label=Rule] strong").all_inner_texts())
        following = page.locator("#findings-pages").get_by_role("button", name="Next")
        if not following.count() or following.is_disabled():
            break
        before = page.locator("#findings-count").inner_text()
        following.click()
        expect(page.locator("#findings-count")).not_to_have_text(before)
    assert seen == {r.id for r in RULES}


def test_whole_flow_with_the_keyboard(page):
    page.locator("#files").set_input_files({"name": "k.tf", "mimeType": "text/plain", "buffer": UNKNOWN})
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="Skip to content")).to_be_focused()

    def tab_to(locator):
        for _ in range(40):
            if locator.evaluate("e => e === document.activeElement"):
                outline = locator.evaluate("e => getComputedStyle(e).outlineStyle")
                assert outline != "none", "focus must be visible"
                return
            page.keyboard.press("Tab")
        pytest.fail(f"Tab never reached {locator}")

    tab_to(page.locator("#files"))
    tab_to(page.locator("#label"))
    page.keyboard.type("Typed")
    page.keyboard.press("Enter")
    expect(page.locator("#scan-name")).to_have_text("Typed")
    tab_to(page.locator("#f-severity"))
    tab_to(page.get_by_role("button", name=re.compile("Delete Typed")))
    page.keyboard.press("Enter")
    page.keyboard.press("Tab")
    expect(page.locator("#confirm-yes")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.get_by_role("heading", name="No scans yet")).to_be_visible()


def test_every_state_has_a_word_and_a_symbol(page):
    scan(page, *insecure())
    tags = page.locator(".tag").all_inner_texts()
    assert len(tags) > 10
    for words in tags:
        symbol, word = words.split(maxsplit=1)
        assert symbol in "‼▲◆•✓?✕" and word.strip().isprintable() and len(word) > 2


# --- the AI review ---

LABEL = "AI suggestions, not part of the score. Please check them."
UNDECIDED = ("main.tf", b"""
variable "enc" {}
variable "prod" {}
resource "aws_ebs_volume" "absent" { encrypted = var.enc }
resource "aws_ebs_volume" "choice" { encrypted = var.prod ? true : false }
""")


def hostile(data):
    reply = answer(data)
    reply["findings"][1]["reason"] = "<img src=x onerror=alert(1)><b>bold</b> " + "long" * 60
    reply["extra_risks"][0]["title"] = "<script>alert(1)</script>"
    return reply


def test_no_sign_of_the_ai_review_when_it_is_off(page):
    expect(page.get_by_label("Ask AI to review")).to_be_hidden()
    scan(page, UNDECIDED)
    expect(page.locator("#findings tr")).to_have_count(2)
    expect(page.locator("#ai")).to_be_hidden()


@pytest.mark.ai
@pytest.mark.dotenv
def test_the_checkbox_appears_when_an_env_file_turns_it_on(page, request):
    box = page.get_by_label("Ask AI to review")
    expect(box).to_be_visible()
    expect(box).not_to_be_checked()
    scan(page, UNDECIDED)
    assert request.node.ai_requests == []
    box.check()
    scan(page, UNDECIDED)
    expect(page.locator("#ai-suggestions tr")).to_have_count(2)
    assert len(request.node.ai_requests) == 1


@pytest.mark.ai(reply=hostile)
@pytest.mark.parametrize("width", [1280, 360])
def test_ai_review_section(page, request, width):
    page.set_viewport_size({"width": width, "height": 900})
    box = page.get_by_label("Ask AI to review")
    expect(box).not_to_be_checked()
    expect(page.get_by_text("Redacted settings will be sent to Anthropic.")).to_be_visible()
    scan(page, UNDECIDED, label="Not asked")
    expect(page.locator("#ai")).to_be_hidden()
    assert request.node.ai_requests == []

    box.check()
    scan(page, UNDECIDED, label="Asked")
    section = page.get_by_role("region", name=LABEL)
    expect(section).to_be_visible()
    expect(section.get_by_role("heading", name=LABEL)).to_be_visible()
    rows = section.locator("#ai-suggestions tr")
    expect(rows).to_have_count(2)
    expect(rows.nth(0)).to_contain_text("Cannot tell")
    expect(rows.nth(1)).to_contain_text("Likely risky")
    expect(rows.nth(1)).to_contain_text("<b>bold</b>")  # shown as typed, not as HTML
    expect(section.locator("#ai-risks tr")).to_contain_text("<script>alert(1)</script>")
    assert section.locator("img, b, script").count() == 0
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    # Apart from the findings and the score.
    expect(page.locator("#findings tr")).to_have_count(2)
    expect(page.locator("#findings")).not_to_contain_text("Likely risky")
    expect(page.locator("#note")).to_contain_text("Incomplete: 2 unknown checks")
    expect(box).not_to_be_checked()  # asked for one scan at a time
    assert len(request.node.ai_requests) == 1

    # Kept with its scan.
    page.get_by_role("button", name="Open Not asked").click()
    expect(page.locator("#scan-name")).to_have_text("Not asked")
    expect(section).to_be_hidden()
    page.get_by_role("button", name="Open Asked").click()
    expect(section).to_be_visible()


@pytest.mark.ai(status=400)
def test_a_failed_ai_review_is_explained(page):
    page.get_by_label("Ask AI to review").check()
    scan(page, UNDECIDED)
    section = page.get_by_role("region", name=LABEL)
    expect(section).to_contain_text("AI review unavailable")
    expect(section).to_contain_text("did not accept the request")
    expect(section).not_to_contain_text("SERVER-DETAIL")
    expect(section.locator("table:visible")).to_have_count(0)
    expect(page.locator("#findings tr")).to_have_count(2)


@pytest.mark.ai()
def test_what_was_left_out_is_said(page):
    volumes = "\n".join(
        f'variable "v{n}" {{}}\nresource "aws_ebs_volume" "n{n}" {{\n  encrypted = var.v{n}\n}}'
        for n in range(23)
    )
    page.get_by_label("Ask AI to review").check()
    scan(page, ("main.tf", volumes.encode()))
    expect(page.locator("#ai")).to_contain_text("Left out because of the size limit: 3 unknown findings.")
