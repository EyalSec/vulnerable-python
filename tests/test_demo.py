"""Smoke tests for the demo app under plain Python.

They check that the catalogue and the routes agree, and that the flaws are
still there: under ordinary Python the injected request must succeed, because
that is what the demo exists to show. Only routes that touch nothing outside
the app's own fixtures are exercised here.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as demo  # noqa: E402


@pytest.fixture()
def client():
    return demo.app.test_client()


def test_every_catalogued_route_exists():
    rules = {(r.rule, m) for r in demo.app.url_map.iter_rules() for m in r.methods}
    for row in demo.ENDPOINTS:
        method, path = row[1], row[2]
        assert (path, method) in rules, f"{method} {path} is in ENDPOINTS but not routed"


def test_landing_page_lists_the_catalogue(client):
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    for row in demo.ENDPOINTS:
        assert row[2] in body, f"{row[2]} missing from the landing page"


def test_sqli_normal_request_returns_one_user(client):
    resp = client.get("/sqli", query_string={"name": "alice"})
    assert resp.status_code == 200
    assert [r[1] for r in resp.get_json()["rows"]] == ["alice"]


def test_sqli_injection_still_dumps_every_row(client):
    resp = client.get("/sqli", query_string={"name": "x' OR '1'='1"})
    assert resp.status_code == 200
    assert sorted(r[1] for r in resp.get_json()["rows"]) == ["admin", "alice", "bob"]


def test_path_traversal_still_escapes_the_sample_dir(client):
    assert client.get("/path", query_string={"file": "notes.txt"}).status_code == 200
    resp = client.get("/path", query_string={"file": "../flag.txt"})
    assert resp.status_code == 200
    assert "EYALSEC{path_traversal_escaped_the_sandbox}" in resp.get_data(as_text=True)


BROWSER = {"Accept": "text/html,application/xhtml+xml"}


def test_home_says_open_source_and_links_to_the_code(client):
    home = client.get("/", headers=BROWSER).get_data(as_text=True)
    assert "One open source app" in home
    assert "vulnerable-python is open source" in home
    assert "https://github.com/EyalSec/vulnerable-python" in home
    assert home.count("View the code") >= len(demo.ENDPOINTS)


def test_every_browser_page_links_to_the_code(client):
    page = client.get("/sqli?name=alice", headers=BROWSER).get_data(as_text=True)
    assert "See the code that produced this page" in page
    assert "/blob/main/app.py#L" in page


def test_non_browser_clients_get_the_plain_response(client):
    resp = client.get("/sqli?name=alice")
    assert resp.mimetype == "application/json"
    assert "open source" not in resp.get_data(as_text=True)


def test_browser_view_escapes_the_response(client):
    page = client.get("/sqli?name=<b>x</b>", headers=BROWSER).get_data(as_text=True)
    assert "<b>x</b>" not in page


def test_every_vulnerable_route_has_a_working_safe_sibling(client):
    # each secure sibling returns 200 with ordinary input
    safe = {row[2]: row[8] for row in demo.ENDPOINTS if len(row) > 8 and row[8]}
    assert "/sqli" in safe and "/cmd" in safe and "/marshal" in safe
    for url in set(safe.values()):
        if url.startswith("/safe/ssrf"):
            continue  # keep the suite off the network, like the rest of the file
        resp = client.get(url)
        assert resp.status_code == 200, f"{url} -> {resp.status_code}"


def test_safe_siblings_refuse_the_attack_input(client):
    for url, code in [
        ("/safe/eval?expr=__import__('os').getuid()", 400),
        ("/safe/path?file=../flag.txt", 400),
        ("/safe/import?module=os", 400),
        ("/safe/cmd?host=127.0.0.1; id", 400),
        ("/safe/ssrf?url=http://169.254.169.254/", 400),
    ]:
        assert client.get(url).status_code == code, url


def test_safe_sqli_is_parameterised_and_hides_the_secret(client):
    data = client.get("/safe/sqli?name=alice").get_json()
    assert data["query"].endswith("name = ?")
    assert all("secret" not in k for row in data["rows"] for k in [str(row)])


def test_landing_shows_open_source_title_and_icon(client):
    body = client.get("/", headers=BROWSER).get_data(as_text=True)
    assert "<title>vulnerable-python" in body and "EyalSec" in body
    assert "/favicon.ico" in body
    assert body.count("Safe version (works)") >= 10
    assert "Copy command" in body  # POST rows are clickable (copy), not dead text


def test_favicon_is_served_as_an_icon(client):
    resp = client.get("/favicon.ico")
    assert resp.status_code == 200
    assert "icon" in resp.mimetype or "image" in resp.mimetype
    assert resp.get_data().startswith(b"\x00\x00\x01\x00")  # ICO magic, not HTML


def test_post_sample_payloads_exist(client):
    for name in ("pickle", "marshal", "xxe"):
        resp = client.get(f"/sample/{name}")
        assert resp.status_code == 200 and len(resp.get_data()) > 0


class _StoppedCursor:
    """Stands in for the database when es-python stops the query: the driver
    call raises the same RuntimeError es-python raises in Protect mode."""
    def execute(self, query, *a):
        raise RuntimeError("EyalSec: untrusted data from fd:10 reached sink sqlite execute")

    def close(self):
        pass


def test_stopped_attack_page_shows_alarm_code_and_value(client, monkeypatch):
    monkeypatch.setattr(demo, "db_connect", lambda: _StoppedCursor())
    resp = client.get("/sqli", query_string={"name": "x' OR '1'='1"}, headers=BROWSER)
    assert resp.status_code == 403
    page = resp.get_data(as_text=True)
    assert "CRITICAL" in page and "SQL injection" in page
    assert "The query never reached the database." in page
    assert "STOPPED HERE" in page
    # the real line of the sink, struck through, and the query that reached it
    sink_line = demo.VIEW_SOURCE["sqli"][0] + next(
        i for i, ln in enumerate(demo.VIEW_SOURCE["sqli"][1]) if "db.execute(query)" in ln)
    assert 'class="ln hit"><span class="n">%d<' % sink_line in page
    assert "<mark>x&#x27; OR &#x27;1&#x27;=&#x27;1</mark>" in page
    assert "SELECT id, name, bio, secret FROM users WHERE name = &#x27;<mark>" in page
    assert "/safe/sqli?name=alice" in page


def test_stopped_attack_page_escapes_the_input(client, monkeypatch):
    monkeypatch.setattr(demo, "db_connect", lambda: _StoppedCursor())
    page = client.get("/sqli?name=<script>alert(1)</script>", headers=BROWSER).get_data(as_text=True)
    assert "<script>alert(1)" not in page


def test_stopped_attack_plain_client_gets_plain_text(client, monkeypatch):
    monkeypatch.setattr(demo, "db_connect", lambda: _StoppedCursor())
    resp = client.get("/sqli?name=x")
    assert resp.status_code == 403 and resp.mimetype == "text/plain"
    assert resp.get_data(as_text=True).startswith("Stopped by EyalSec es-python.")


def _policy_block(*_a, **_k):
    import urllib.error
    raise urllib.error.URLError(PermissionError(
        13, "outbound connection to http://169.254.169.254:80/ blocked by policy"))


def test_ssrf_refused_by_the_outbound_policy_is_a_stopped_page(client, monkeypatch):
    monkeypatch.setattr(demo.urllib.request, "urlopen", _policy_block)
    resp = client.get("/ssrf?url=http://169.254.169.254/", headers=BROWSER)
    assert resp.status_code == 403
    page = resp.get_data(as_text=True)
    assert "Server-side request forgery" in page and "STOPPED HERE" in page
    sink_line = demo.VIEW_SOURCE["ssrf"][0] + next(
        i for i, ln in enumerate(demo.VIEW_SOURCE["ssrf"][1]) if "urlopen(url" in ln)
    assert 'class="ln hit"><span class="n">%d<' % sink_line in page
    plain = client.get("/ssrf?url=http://169.254.169.254/")
    assert plain.status_code == 403
    assert "blocked by policy" in plain.get_data(as_text=True)


def test_ssrf_ordinary_failure_is_still_reported(client, monkeypatch):
    def refused(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(demo.urllib.request, "urlopen", refused)
    resp = client.get("/ssrf?url=http://10.0.0.1/")
    assert resp.status_code == 200 and resp.get_json()["reached"] is False


def test_live_demo_lists_only_routes_it_stops(client, monkeypatch):
    monkeypatch.setattr(demo, "LIVE_DEMO", True)
    page = client.get("/", headers=BROWSER).get_data(as_text=True)
    assert "Never expose it to the internet" not in page
    assert "Safe to attack here." in page
    for row in demo.ENDPOINTS:
        shown = 'class="path">%s<' % row[2] in page
        assert shown == (row[2] not in demo.LIVE_HIDDEN), row[2]
    resp = client.get("/format?template=x", headers=BROWSER)
    assert resp.status_code == 404
    assert "not part of the live demo" in resp.get_data(as_text=True)
    assert client.post("/pickle", data=b"x").status_code == 404


def test_local_copy_keeps_every_route(client):
    assert not demo.LIVE_DEMO
    page = client.get("/", headers=BROWSER).get_data(as_text=True)
    assert "Never expose it to the internet" in page
    assert client.get("/format?template=x").status_code == 200
    assert all(p in {r[2] for r in demo.ENDPOINTS} for p in demo.LIVE_HIDDEN)
