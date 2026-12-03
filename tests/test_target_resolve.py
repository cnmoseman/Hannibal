"""Unit tests for src.safeguards.target_resolve — the command-target resolver that lets the CP
attribute an operator-run command to the matching asset. No real DNS: a fake resolver is injected."""
from src.safeguards.target_resolve import resolve_primary, resolve_target, split_target

_FAKE = {"dns.google": "8.8.8.8", "jenkins.barca-logistics.example": "192.0.2.31"}


def _r(host: str) -> str:
    return _FAKE.get(host, "")


def test_split_target_strips_scheme_port_userinfo_keeps_url():
    assert split_target("8.8.8.8") == ("8.8.8.8", "")
    assert split_target("HOST.Example:8443") == ("host.example", "")
    assert split_target("https://dns.google/path?q=1") == ("dns.google", "https://dns.google/path?q=1")
    assert split_target("http://user:pw@host.example:80/x") == ("host.example", "http://user:pw@host.example:80/x")
    assert split_target("") == ("", "")


def test_split_target_ipv6_literal_preserved():
    # bracketed with a port, and bare — the colons must not be mistaken for a port separator
    assert split_target("[2001:4860:4860::8888]:443") == ("2001:4860:4860::8888", "")
    assert split_target("2001:4860:4860::8888") == ("2001:4860:4860::8888", "")


def test_resolve_target_ip_literal_is_its_own_ip():
    assert resolve_target("8.8.8.8", resolve=_r) == {"host": "8.8.8.8", "ip": "8.8.8.8", "url": ""}


def test_resolve_target_hostname_resolves_and_keeps_url():
    assert resolve_target("https://dns.google/x", resolve=_r) == {
        "host": "dns.google", "ip": "8.8.8.8", "url": "https://dns.google/x"}


def test_resolve_target_unresolvable_keeps_host_blank_ip():
    assert resolve_target("nope.invalid", resolve=_r) == {"host": "nope.invalid", "ip": "", "url": ""}


def test_resolve_target_never_raises_on_resolver_error():
    def boom(_h):
        raise OSError("dns down")
    assert resolve_target("host.example", resolve=boom) == {"host": "host.example", "ip": "", "url": ""}


def test_resolve_primary_prefers_a_target_that_resolves():
    # first target is unresolvable; the second resolves -> the resolved one is chosen
    assert resolve_primary(["nope.invalid", "https://dns.google"], resolve=_r) == {
        "host": "dns.google", "ip": "8.8.8.8", "url": "https://dns.google"}


def test_resolve_primary_falls_back_to_first_host_when_none_resolve():
    assert resolve_primary(["a.invalid", "b.invalid"], resolve=_r)["host"] == "a.invalid"


def test_resolve_primary_empty_targets():
    assert resolve_primary([], resolve=_r) == {"host": "", "ip": "", "url": ""}
