"""wpscan WPVulnDB token: registered as an OSINT credential and injected via the
WPSCAN_API_TOKEN environment variable — NEVER as --api-token in argv (the command
string is audit-logged and shown in the UI, so the token must never appear there).
"""
import asyncio

import pytest

import src.database as db
from src.safeguards import executor
from src.osint import api_services


# ── PART 1: credential registration ───────────────────────────────────────────
def test_wpscan_token_is_a_registered_credential_field():
    assert "wpscan_api_token" in api_services.all_field_keys()


def test_wpscan_service_is_app_native_not_theharvester():
    svc = next(s for s in api_services.SERVICES if s["id"] == "wpscan")
    assert svc["category"] == "Web & Tech"
    assert svc["th_source"] is None                      # app-native, no -b source
    assert [f["key"] for f in svc["fields"]] == ["wpscan_api_token"]


# ── PART 2: env injection (_extra_env_for_command) ────────────────────────────
def test_wpscan_command_gets_token_in_env_not_argv(monkeypatch):
    monkeypatch.delenv("WPSCAN_API_TOKEN", raising=False)
    monkeypatch.setattr(executor, "_wpscan_api_token", lambda: "SECRET-TOKEN-123")
    env, note = executor._extra_env_for_command("wpscan --url https://blog.example.com --enumerate vp")
    assert env == {"WPSCAN_API_TOKEN": "SECRET-TOKEN-123"}
    assert "SECRET-TOKEN-123" not in note                # note names the var, never the value
    assert "WPSCAN_API_TOKEN" in note


def test_non_wpscan_command_gets_no_token(monkeypatch):
    monkeypatch.setattr(executor, "_wpscan_api_token", lambda: "SECRET-TOKEN-123")
    env, note = executor._extra_env_for_command("nmap -sV 10.0.0.1")
    assert env == {} and note == ""


def test_wpscan_with_no_configured_token_is_noop(monkeypatch):
    monkeypatch.delenv("WPSCAN_API_TOKEN", raising=False)
    monkeypatch.setattr(executor, "_wpscan_api_token", lambda: "")
    env, note = executor._extra_env_for_command("wpscan --url https://blog.example.com")
    assert env == {} and note == ""                      # wpscan still runs, sans vuln DB


def test_operator_supplied_api_token_in_argv_wins(monkeypatch):
    monkeypatch.delenv("WPSCAN_API_TOKEN", raising=False)
    monkeypatch.setattr(executor, "_wpscan_api_token", lambda: "SECRET-TOKEN-123")
    # Operator put --api-token on the line themselves — don't override it from the store.
    env, note = executor._extra_env_for_command("wpscan --url https://x --api-token THEIRS")
    assert env == {} and note == ""


def test_inherited_env_token_wins(monkeypatch):
    monkeypatch.setenv("WPSCAN_API_TOKEN", "FROM-ENV")
    monkeypatch.setattr(executor, "_wpscan_api_token", lambda: "SECRET-TOKEN-123")
    # An already-exported WPSCAN_API_TOKEN is inherited by the child via os.environ.copy();
    # we don't re-inject (and don't clobber it with the stored value).
    env, note = executor._extra_env_for_command("wpscan --url https://x")
    assert env == {} and note == ""


def test_wpscan_token_resolves_through_the_creds_loader(monkeypatch):
    """_wpscan_api_token uses the same decrypt path as the rest of OSINT."""
    monkeypatch.delenv("WPSCAN_API_TOKEN", raising=False)
    import src.osint.breach as breach
    monkeypatch.setattr(breach, "_load_creds", lambda: {"wpscan_api_token": "LOADED-123"})
    assert executor._wpscan_api_token() == "LOADED-123"


# ── PART 2 integration: token reaches the subprocess ENV, never the argv ───────
class _FakeStdout:
    async def read(self, _n):
        return b""                                       # immediate EOF


class _FakeProc:
    def __init__(self):
        self.returncode = 0
        self.stdout = _FakeStdout()
        self.stdin = None

    async def wait(self):
        self.returncode = 0
        return 0

    def kill(self):
        pass


def _seed(tmp_path):
    db.init_db(str(tmp_path / "t.db"))
    with db.get_conn() as c:
        c.execute("INSERT INTO engagements (id,name,scope_json,status,created_at,updated_at) "
                  "VALUES ('e1','T','{}','active','now','now')")


def test_exec_stream_passes_token_via_env_and_keeps_it_out_of_the_command(tmp_path, monkeypatch):
    _seed(tmp_path)
    monkeypatch.delenv("WPSCAN_API_TOKEN", raising=False)
    import src.osint.breach as breach
    monkeypatch.setattr(breach, "_load_creds", lambda: {"wpscan_api_token": "SECRET-TOKEN-123"})

    captured: dict = {}

    async def fake_exec(*args, **kwargs):
        captured["argv"] = args
        captured["env"] = kwargs.get("env")
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    async def _collect():
        out = []
        async for chunk in executor._exec_stream(
            "wpscan --url https://blog.example.com --enumerate vp", "e1", "tester", {}, 30
        ):
            out.append(chunk)
        return "".join(out)

    output = asyncio.run(_collect())

    # (a) token landed in the child process ENV
    assert captured["env"]["WPSCAN_API_TOKEN"] == "SECRET-TOKEN-123"
    # (b) token is NOT in the executed shell string (argv[2] = the `-c` command)
    run_command = captured["argv"][2]
    assert "SECRET-TOKEN-123" not in run_command
    assert "--api-token" not in run_command
    # (c) token is NOT in anything streamed back / audit-logged
    assert "SECRET-TOKEN-123" not in output
