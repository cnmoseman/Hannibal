"""Tests for scope gating logic."""
import pytest
from src.safeguards.scope_gate import check_scope, extract_targets, parse_scope


SCOPE_SINGLE_NET = {
    "cidrs": ["192.168.1.0/24"],
    "domains": ["target.local", "*.lab.internal"],
    "ips": [],
}

SCOPE_WITH_WINDOW = {
    "cidrs": ["10.10.0.0/16"],
    "domains": [],
    "ips": [],
    "time_window": {
        "start": "2020-01-01T00:00:00+00:00",
        "end": "2099-12-31T23:59:59+00:00",
    },
}

SCOPE_EXPIRED_WINDOW = {
    "cidrs": ["10.0.0.0/8"],
    "domains": [],
    "ips": [],
    "time_window": {
        "start": "2020-01-01T00:00:00+00:00",
        "end": "2020-01-02T00:00:00+00:00",
    },
}


class TestExtractTargets:
    def test_extracts_ipv4(self):
        targets = extract_targets("nmap -sV 192.168.1.10")
        assert "192.168.1.10" in targets

    def test_extracts_multiple_ips(self):
        targets = extract_targets("nmap 10.0.0.1 10.0.0.2")
        assert "10.0.0.1" in targets
        assert "10.0.0.2" in targets

    def test_extracts_domain(self):
        targets = extract_targets("gobuster dir -u http://target.local/")
        assert "target.local" in targets

    def test_ignores_yaml_extension(self):
        targets = extract_targets("cat tools/nmap.yaml")
        assert not any(t.endswith(".yaml") for t in targets)

    def test_empty_command(self):
        assert extract_targets("ls -la") == []

    def test_ignores_url_path_filenames(self):
        # Path segments like '/Login.asp' must not be mistaken for hostnames.
        cmd = ("whatweb http://testasp.vulnweb.com/Login.asp "
               "http://testasp.vulnweb.com/Register.asp "
               "http://testasp.vulnweb.com/showforum.asp?id=0")
        targets = extract_targets(cmd)
        assert targets == ["testasp.vulnweb.com"]

    def test_url_path_command_stays_in_scope(self):
        scope = {"domains": ["testasp.vulnweb.com"], "ips": [], "cidrs": []}
        cmd = "whatweb http://testasp.vulnweb.com/Login.asp http://testasp.vulnweb.com/Search.asp"
        assert check_scope(cmd, scope).allowed is True

    def test_ignores_nmap_script_arg_keys(self):
        # NSE script-args like 'http-sql-injection.maxpages=20' look like a hostname
        # but are tool parameters — they must not be treated as targets.
        cmd = ("nmap --script http-sql-injection "
               "--script-args http-sql-injection.maxpages=20 testasp.vulnweb.com")
        targets = extract_targets(cmd)
        assert "testasp.vulnweb.com" in targets
        assert "http-sql-injection.maxpages" not in targets

    def test_script_arg_command_stays_in_scope(self):
        scope = {"domains": ["testasp.vulnweb.com"], "ips": [], "cidrs": []}
        cmd = ("nmap --script-args http-sql-injection.maxpages=20,smtp-open-relay.domain=x "
               "testasp.vulnweb.com")
        assert check_scope(cmd, scope).allowed is True

    def test_ignores_user_agent_version_as_ip(self):
        # The 4-octet "Chrome/150.0.0.0" in a browser User-Agent is a version string,
        # not a target — it must not be extracted as an IP (it was leaking into the
        # audit-log spreadsheet copy and could falsely trip the scope gate).
        cmd = ('whatweb --user-agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
               'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36" '
               "https://real-target.example")
        targets = extract_targets(cmd)
        assert "150.0.0.0" not in targets
        assert "real-target.example" in targets

    def test_user_agent_command_stays_in_scope(self):
        # A command whose only IP-shaped token is the UA version must not be blocked.
        scope = {"domains": ["real-target.example"], "ips": [], "cidrs": []}
        cmd = ('curl -A "Mozilla/5.0 ... Chrome/150.0.0.0 Safari/537.36" '
               "https://real-target.example")
        assert check_scope(cmd, scope).allowed is True

    def test_real_ip_after_slash_free_context_still_extracted(self):
        # Guard against over-stripping: a genuine bare-IP target is still captured.
        assert extract_targets("nmap -sV 203.0.113.7") == ["203.0.113.7"]

    def test_extracts_ipv6_compressed(self):
        # The "::"-compressed form the old regex silently missed (audit H5).
        assert "2606:4700::1111" in extract_targets("nmap -6 2606:4700::1111")

    def test_extracts_ipv6_loopback_and_full(self):
        assert "::1" in extract_targets("ping6 ::1")
        assert "2001:db8:0:0:0:0:0:1" in extract_targets("nmap 2001:db8:0:0:0:0:0:1")

    def test_non_ipv6_colon_tokens_not_extracted(self):
        # host:port and MAC-like tokens must not be nominated as IPv6 targets.
        targets = extract_targets("nmap 00:11:22:33:44:55 example.com:8080")
        assert "00:11:22:33:44:55" not in targets

    def test_ipv6_regex_not_confused_by_word_internal_colons(self):
        # 'sekurlsa::logonpasswords' embeds 'a::' which validates as IPv6 — but it is
        # inside a word, so it must NOT be nominated as a target (else mimikatz-style
        # args would trip the scope gate). Regression guard for the H5 IPv6 change.
        targets = extract_targets("mimikatz sekurlsa::logonpasswords")
        assert targets == []

    # ── M1: single-label internal hosts ─────────────────────────────────────
    def test_unc_host_extracted(self):
        assert "fileserver" in extract_targets("smbclient //fileserver/share -U admin")

    def test_bare_host_to_network_tool_extracted(self):
        assert "intranet-dc" in extract_targets("nmap intranet-dc")
        assert "intranet" in extract_targets("nmap -p 80 intranet")
        assert "intranet" in extract_targets("ping intranet")

    def test_bare_host_flag_values_not_over_captured(self):
        # Values that follow a flag must NOT be treated as targets (no over-block): the
        # port, the script name, and an output filename all sit right after a flag.
        targets = extract_targets("nmap -p 80 --script vuln -oN report intranet")
        assert "intranet" in targets
        assert "80" not in targets
        assert "vuln" not in targets
        assert "report" not in targets   # -oN output filename, not a host

    def test_conservative_miss_flag_immediately_before_target(self):
        # KNOWN LIMITATION (documented): a bare host right after a valueless flag is not
        # captured, because it's indistinguishable from a value-taking flag's argument
        # (e.g. `-oN outputfile`). Safe under-capture — never an over-block.
        assert "intranet" not in extract_targets("nmap -sV intranet")

    def test_bare_token_ignored_for_non_target_tool(self):
        # gobuster is not a bare-host tool; its bare args must not be nominated.
        assert extract_targets("gobuster dir something") == []

    def test_single_label_out_of_scope_blocked(self):
        scope = {"domains": ["example.com"], "ips": [], "cidrs": []}
        res = check_scope("nmap intranet", scope)
        assert res.allowed is False
        assert "intranet" in res.blocked_targets

    def test_ipv6_out_of_scope_blocked(self):
        # H5 core: an out-of-scope compressed IPv6 target must be BLOCKED, not allowed.
        scope = {"cidrs": ["2001:db8::/32"], "ips": [], "domains": []}
        res = check_scope("nmap -6 2606:4700::1111", scope)
        assert res.allowed is False
        assert "2606:4700::1111" in res.blocked_targets

    def test_ipv6_in_scope_allowed(self):
        scope = {"cidrs": ["2001:db8::/32"], "ips": [], "domains": []}
        assert check_scope("nmap -6 2001:db8::5", scope).allowed is True

    # ── S-C: alternate IPv4 encodings ────────────────────────────────────────
    def test_decimal_encoded_ip_extracted(self):
        # 134744072 == 8.8.8.8 — a packed-decimal host that slips every dotted pattern.
        assert extract_targets("nmap 134744072") == ["8.8.8.8"]

    def test_hex_encoded_ip_extracted(self):
        assert extract_targets("ping 0x08080808") == ["8.8.8.8"]

    def test_dotted_octal_encoded_ip_extracted(self):
        assert extract_targets("nmap 0010.0010.0010.0010") == ["8.8.8.8"]

    def test_encoded_ip_in_url_extracted(self):
        assert extract_targets("curl http://134744072/") == ["8.8.8.8"]

    def test_encoded_out_of_scope_ip_blocked(self):
        # The whole point of S-C: an out-of-scope IP written in decimal must be BLOCKED, not
        # silently allowed for lack of a recognizable target.
        scope = {"domains": ["example.com"], "ips": [], "cidrs": []}
        res = check_scope("nmap 134744072", scope)
        assert res.allowed is False
        assert "8.8.8.8" in res.blocked_targets

    def test_ports_and_counts_not_treated_as_targets(self):
        # Small bare integers are ports/counts/rates, never hosts — no false target.
        assert extract_targets("nmap -p 80 --top-ports 100 --min-rate 5000 example.com") == [
            "example.com"]

    def test_version_token_not_treated_as_encoded_ip(self):
        # A UA version like Chrome/150.0.0.0 must not be decoded into a target.
        cmd = ('curl -A "Mozilla/5.0 ... Chrome/150.0.0.0 Safari/537.36" '
               "https://real-target.example")
        targets = extract_targets(cmd)
        assert targets == ["real-target.example"]

    def test_partial_dotted_numeric_not_phantom_decoded(self):
        # inet_aton is lenient (192.168 -> 192.0.0.168, 192.168.1 -> 192.168.0.1). A partial
        # 2-/3-part dotted-numeric token must NOT be decoded into a phantom canonical target
        # (review fix): only a dotless whole or a full 4-octet form is a real encoded IP.
        assert "192.0.0.168" not in extract_targets("curl http://192.168/")
        assert "192.168.0.1" not in extract_targets("nmap 192.168.1")
        # a genuine full dotted-quad still extracts as itself
        assert extract_targets("nmap 192.168.1.5") == ["192.168.1.5"]

    # ── S-A: hydra service-module positional ─────────────────────────────────
    def test_hydra_service_module_not_a_target(self):
        # `hydra -l a -P w <host> ssh` — only <host> is a target; the ssh service module is not.
        assert extract_targets("hydra -l a -P w scanme.example.com ssh") == [
            "scanme.example.com"]

    def test_hydra_hyphenated_service_module_not_a_target(self):
        assert extract_targets("hydra -l a -P w intranet-dc http-post-form") == ["intranet-dc"]

    # ── S-B / S-D: quoted + userinfo URLs ────────────────────────────────────
    def test_single_quoted_url_host_has_no_trailing_quote(self):
        assert extract_targets("sqlmap -u 'https://scanme.example.com'") == [
            "scanme.example.com"]

    def test_userinfo_url_strips_credentials(self):
        # user:pw@host must yield the host, never the 'user' userinfo token.
        assert extract_targets("curl https://admin:secret@scanme.example.com/x") == [
            "scanme.example.com"]

    def test_userinfo_and_port_url(self):
        assert extract_targets("curl 'http://u:p@scanme.example.com:8080/path'") == [
            "scanme.example.com"]


class TestTimeWindowFailClosed:
    """L6: an unparseable/partial time_window must FAIL CLOSED (block), not fail open."""

    def test_malformed_window_missing_end_blocks(self):
        scope = {"cidrs": ["10.0.0.0/8"], "ips": [], "domains": [],
                 "time_window": {"start": "2020-01-01T00:00:00+00:00"}}
        res = check_scope("nmap 10.0.0.1", scope)
        assert res.allowed is False
        assert "window" in res.reason.lower()

    def test_unparseable_iso_window_blocks(self):
        scope = {"cidrs": ["10.0.0.0/8"], "ips": [], "domains": [],
                 "time_window": {"start": "not-a-date", "end": "also-bad"}}
        res = check_scope("nmap 10.0.0.1", scope)
        assert res.allowed is False

    def test_non_dict_window_blocks(self):
        scope = {"cidrs": ["10.0.0.0/8"], "ips": [], "domains": [],
                 "time_window": "whenever"}
        res = check_scope("nmap 10.0.0.1", scope)
        assert res.allowed is False

    def test_absent_window_allows(self):
        # No window at all is not a malformed window — it means "no time boundary".
        scope = {"cidrs": ["10.0.0.0/8"], "ips": [], "domains": []}
        assert check_scope("nmap 10.0.0.1", scope).allowed is True


class TestScopeFacets:
    """Discovered facets of an authorized domain (subdomains + resolved IP) are in-scope."""

    def test_subdomain_of_authorized_domain_in_scope(self):
        scope = {"domains": ["testasp.vulnweb.com"], "ips": [], "cidrs": []}
        assert check_scope("whatweb http://www.testasp.vulnweb.com/", scope).allowed is True

    def test_resolved_ip_of_authorized_domain_in_scope(self, monkeypatch):
        import src.safeguards.scope_gate as sg
        monkeypatch.setattr(sg, "_resolve_domain_ips",
                            lambda d: frozenset({"44.238.29.244"}))
        # DNS-based scope expansion is opt-in (audit S7) — the engagement must enable it.
        scope = {"domains": ["testasp.vulnweb.com"], "ips": [], "cidrs": [],
                 "resolve_dns_expansion": True}
        assert check_scope("nmap -sV 44.238.29.244", scope).allowed is True

    def test_unrelated_ip_still_blocked(self, monkeypatch):
        import src.safeguards.scope_gate as sg
        monkeypatch.setattr(sg, "_resolve_domain_ips",
                            lambda d: frozenset({"44.238.29.244"}))
        scope = {"domains": ["testasp.vulnweb.com"], "ips": [], "cidrs": [],
                 "resolve_dns_expansion": True}
        # A different IP (not what the domain resolves to) is still out of scope.
        assert check_scope("nmap -sV 8.8.8.8", scope).allowed is False

    def test_no_targets_in_local_command(self):
        targets = extract_targets("python3 generate_report.py")
        assert targets == []


class TestScopeGate:
    def test_in_scope_ip(self):
        result = check_scope("nmap -sV 192.168.1.50", SCOPE_SINGLE_NET)
        assert result.allowed is True

    def test_out_of_scope_ip(self):
        result = check_scope("nmap -sV 10.0.0.1", SCOPE_SINGLE_NET)
        assert result.allowed is False
        assert "10.0.0.1" in result.reason
        assert "10.0.0.1" in result.blocked_targets

    def test_in_scope_domain(self):
        result = check_scope("gobuster dir -u http://target.local/", SCOPE_SINGLE_NET)
        assert result.allowed is True

    def test_wildcard_domain_match(self):
        result = check_scope("ffuf -u http://api.lab.internal/", SCOPE_SINGLE_NET)
        assert result.allowed is True

    def test_out_of_scope_domain(self):
        result = check_scope("nikto -h evil.example.com", SCOPE_SINGLE_NET)
        assert result.allowed is False
        assert "evil.example.com" in result.blocked_targets

    def test_no_target_command_allowed(self):
        result = check_scope("python3 script.py", SCOPE_SINGLE_NET)
        assert result.allowed is True

    def test_active_time_window_allows(self):
        result = check_scope("nmap 10.10.1.1", SCOPE_WITH_WINDOW)
        assert result.allowed is True

    def test_expired_time_window_blocks(self):
        result = check_scope("nmap 10.0.0.1", SCOPE_EXPIRED_WINDOW)
        assert result.allowed is False
        assert "window" in result.reason.lower()

    def test_mixed_in_and_out_blocks(self):
        """One in-scope, one out-of-scope → blocked."""
        result = check_scope("nmap 192.168.1.1 8.8.8.8", SCOPE_SINGLE_NET)
        assert result.allowed is False
        assert "8.8.8.8" in result.blocked_targets
        assert "192.168.1.1" not in result.blocked_targets

    def test_individual_ip_in_scope(self):
        scope = {"cidrs": [], "ips": ["172.16.0.5"], "domains": []}
        result = check_scope("nmap 172.16.0.5", scope)
        assert result.allowed is True

    def test_individual_ip_not_in_cidr_blocked(self):
        scope = {"cidrs": ["192.168.0.0/24"], "ips": [], "domains": []}
        result = check_scope("nmap 192.168.1.1", scope)
        assert result.allowed is False

    def test_cidr_boundary_last_host(self):
        scope = {"cidrs": ["192.168.1.0/24"], "ips": [], "domains": []}
        result = check_scope("nmap 192.168.1.254", scope)
        assert result.allowed is True

    def test_cidr_broadcast_address(self):
        scope = {"cidrs": ["192.168.1.0/24"], "ips": [], "domains": []}
        result = check_scope("nmap 192.168.1.255", scope)
        assert result.allowed is True

    def test_external_ip_blocked(self):
        result = check_scope("ping 8.8.8.8", SCOPE_SINGLE_NET)
        assert result.allowed is False

    def test_block_reason_mentions_scope(self):
        result = check_scope("nmap 1.2.3.4", SCOPE_SINGLE_NET)
        assert "authorized scope" in result.reason.lower() or "BLOCKED" in result.reason
