"""SPA catch-all static serving.

Regression for the favicon bug: Vite emits favicon.svg / favicon-32.png /
apple-touch-icon.png to the dist ROOT (beside index.html), not under /assets.
The catch-all must return those real files — earlier it masked every non-/assets
path with index.html, so the browser got HTML where it expected an icon.

The catch-all is tokenless, so it must serve ONLY an allowlisted set of static
extensions: a stray secret/build artifact dropped beside index.html must fall
through to index.html, never leak its body.
"""
from fastapi.testclient import TestClient

from src.config import get_config
from src.main import _safe_dist_file, create_app


def _client(tmp_path, monkeypatch) -> TestClient:
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)  # serve_spa only registers when assets/ exists
    (dist / "index.html").write_text("<!doctype html><title>hannibal-app</title>")
    (dist / "favicon.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    (dist / "secret.env").write_text("LLM_API_KEY=topsecret-should-never-serve")
    # load_config() rebuilds the config from disk on every call, so mutating a
    # returned instance won't stick — pin a copy with our temp dist as static_dir.
    cfg = get_config().model_copy(deep=True)
    cfg.server.static_dir = str(dist)
    monkeypatch.setattr("src.main.get_config", lambda: cfg)
    return TestClient(create_app())


def test_dist_root_favicon_is_served_as_a_file(tmp_path, monkeypatch):
    r = _client(tmp_path, monkeypatch).get("/favicon.svg")
    assert r.status_code == 200
    assert "svg" in r.headers["content-type"]         # image/svg+xml, not text/html
    assert "<svg" in r.text
    assert "hannibal-app" not in r.text               # NOT the SPA index fallback


def test_disallowed_extension_falls_through_to_index(tmp_path, monkeypatch):
    # A non-allowlisted file beside index.html must not be served on the tokenless path.
    r = _client(tmp_path, monkeypatch).get("/secret.env")
    assert r.status_code == 200
    assert "topsecret-should-never-serve" not in r.text
    assert "hannibal-app" in r.text                   # SPA index, body withheld


def test_unmatched_api_path_still_404s_json(tmp_path, monkeypatch):
    # The allowlist branch must not disturb the /api/* → JSON-404 contract.
    r = _client(tmp_path, monkeypatch).get("/api/does-not-exist")
    assert r.status_code == 404
    assert "hannibal-app" not in r.text


# ── _safe_dist_file guard (unit — the security-critical branch, tested directly so client-side
#    path normalization can't hide a traversal escape) ─────────────────────────────────────────

def test_safe_dist_file_serves_allowlisted_root_file(tmp_path):
    root = tmp_path.resolve()
    (root / "favicon.svg").write_text("<svg/>")
    assert _safe_dist_file(root, "favicon.svg") == root / "favicon.svg"


def test_safe_dist_file_allows_public_subdir(tmp_path):
    root = tmp_path.resolve()
    (root / "icons").mkdir()
    (root / "icons" / "i.png").write_text("x")
    assert _safe_dist_file(root, "icons/i.png") == root / "icons" / "i.png"


def test_safe_dist_file_rejects_disallowed_suffix(tmp_path):
    root = tmp_path.resolve()
    (root / "secret.env").write_text("x")
    assert _safe_dist_file(root, "secret.env") is None


def test_safe_dist_file_blocks_traversal_and_absolute_escape(tmp_path):
    root = (tmp_path / "dist").resolve()
    root.mkdir()
    outside = tmp_path / "outside.svg"          # allowlisted suffix, OUTSIDE the root
    outside.write_text("<svg/>")
    assert _safe_dist_file(root, "../outside.svg") is None    # relative escape
    assert _safe_dist_file(root, str(outside.resolve())) is None   # absolute escape


def test_safe_dist_file_handles_malformed_path(tmp_path):
    root = tmp_path.resolve()
    assert _safe_dist_file(root, "\x00.svg") is None    # embedded NUL — must not raise
    assert _safe_dist_file(root, "") is None


def test_safe_dist_file_missing_file_is_none(tmp_path):
    # Allowlisted suffix but no such file → None (falls through to the SPA index).
    assert _safe_dist_file(tmp_path.resolve(), "nope.svg") is None


def test_index_is_served_no_cache(tmp_path, monkeypatch):
    """The page must revalidate so a rebuilt frontend shows up without a hard reload."""
    client = _client(tmp_path, monkeypatch)
    for path in ("/", "/some/spa/route"):
        r = client.get(path)
        assert "hannibal-app" in r.text and r.headers.get("cache-control") == "no-cache"
    # icons keep their own headers (not forced to no-cache)
    assert client.get("/favicon.svg").headers.get("cache-control") != "no-cache"
