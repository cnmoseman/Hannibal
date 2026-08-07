"""Audit H3/H4: the GoPhish admin key must travel in the Authorization header (not the
URL), and TLS verification must be ON by default with a config path to change it."""
import httpx

from src.integrations.gophish import GophishClient, client_from_config


class _Resp:
    def raise_for_status(self):
        pass

    def json(self):
        return {"ok": True}


def test_create_campaign_key_in_header_not_url(monkeypatch):
    captured = {}

    def fake_post(url, **kw):
        captured["url"] = url
        captured["kw"] = kw
        return _Resp()

    monkeypatch.setattr(httpx, "post", fake_post)
    GophishClient("https://gophish:3333", "SECRETKEY").create_campaign({"name": "x"})

    assert "SECRETKEY" not in captured["url"]                       # H3: not in the URL
    assert "api_key" not in (captured["kw"].get("params") or {})    # H3: not a query param
    assert captured["kw"]["headers"]["Authorization"] == "Bearer SECRETKEY"
    assert captured["kw"]["verify"] is True                         # H4: secure default


def test_summary_key_in_header_not_url(monkeypatch):
    captured = {}

    def fake_get(url, **kw):
        captured["url"] = url
        captured["kw"] = kw
        return _Resp()

    monkeypatch.setattr(httpx, "get", fake_get)
    GophishClient("https://gophish:3333", "SECRETKEY").campaign_summary(7)

    assert "SECRETKEY" not in captured["url"]
    assert captured["kw"]["headers"]["Authorization"] == "Bearer SECRETKEY"


def test_tls_verification_on_by_default():
    assert GophishClient("https://g", "k").verify_tls is True


def test_client_from_config_honours_verify_tls(monkeypatch):
    class _Cfg:
        class gophish:
            base_url = "https://gophish:3333"
            api_key_env = "GOPHISH_API_KEY"
            verify_tls = False   # explicit self-signed-lab opt-out

    monkeypatch.setattr("src.config.get_config", lambda: _Cfg)
    monkeypatch.setenv("GOPHISH_API_KEY", "k")
    client = client_from_config()
    assert client is not None
    assert client.verify_tls is False
