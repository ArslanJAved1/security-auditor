"""The dashboard's files and headers, checked without a browser."""

import re

import pytest

from app.config import STATIC

PAGE = (STATIC / "index.html").read_text()
SCRIPT = (STATIC / "app.js").read_text()


def test_page_and_its_files_are_served(client):
    page = client.get("/")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    links = re.findall(r'(?:src|href)="(/static/[^"]+)"', page.text)
    assert len(links) == 4
    for link in links:
        assert client.get(link).status_code == 200, link


@pytest.mark.parametrize("path", ["/", "/static/app.js", "/health", "/api/v1/scans", "/nope"])
def test_policy_blocks_inline_scripts_everywhere(client, path):
    policy = client.get(path).headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src 'self';" in policy
    assert "unsafe" not in policy and "http" not in policy


def test_policy_covers_refused_requests(client):
    for headers in ({"Origin": "https://evil.example"}, {"Host": "evil.example"}):
        response = client.post("/api/v1/scans", headers=headers)
        assert response.status_code in (400, 403)
        assert "script-src 'self'" in response.headers["content-security-policy"]


def test_only_the_api_reference_has_a_looser_policy(client):
    assert "cdn.jsdelivr.net" in client.get("/docs").headers["content-security-policy"]
    assert "cdn.jsdelivr.net" not in client.get("/docs/x").headers["content-security-policy"]


def test_page_has_no_inline_code_or_remote_files():
    assert not re.search(r"<script(?![^>]*\bsrc=)", PAGE)
    assert not re.search(r"\son\w+=|\sstyle=|<style|javascript:", PAGE)
    for name in ("index.html", "app.js", "styles.css"):
        assert not re.search(r"https?://|//cdn", (STATIC / name).read_text()), name


def test_script_never_parses_text_as_html():
    unsafe = r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|\beval\(|new Function|srcdoc"
    assert not re.search(unsafe, SCRIPT)


def test_chart_js_is_bundled_with_its_license():
    assert "Chart.js v4" in (STATIC / "vendor/chart.umd.min.js").read_text()[:200]
    assert "MIT" in (STATIC / "vendor/chart.LICENSE.md").read_text()
