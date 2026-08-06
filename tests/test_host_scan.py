"""Unit tests for the deterministic per-host scan command builder (host_scan.py)."""
from __future__ import annotations

from src.osint.active_funnel.host_scan import build_commands, node_context
from src.osint.active_funnel.model import Node, NodeType


def _wp_node() -> Node:
    return Node("shop.example.com", NodeType.HOST, data={
        "ip": "203.0.113.10",
        "scheme": "https",
        "http_status": 200,
        "title": "My Shop",
        "server": "Apache",
        "technologies": ["WordPress", "PHP", "Apache"],
        "open_ports": [{"port": 443, "service": "https", "version": "Apache 2.4"}],
        "shodan": {"vulns": ["CVE-2021-1234"]},
    })


def test_build_commands_has_the_five_generics():
    cmds = build_commands(_wp_node())
    ids = [c["id"] for c in cmds]
    for expected in ("nuclei", "ffuf", "feroxbuster", "nikto", "nmap"):
        assert expected in ids, f"missing generic command {expected}"
    # every command carries the fields the panel renders
    for c in cmds:
        assert c["command"].strip()
        assert c["tool"]
        assert c["id"]


def test_web_scans_target_the_host_url():
    cmds = {c["id"]: c["command"] for c in build_commands(_wp_node())}
    assert "https://shop.example.com" in cmds["nuclei"]
    assert "https://shop.example.com/FUZZ" in cmds["ffuf"]
    assert "-w " in cmds["ffuf"] and "-w " in cmds["feroxbuster"]
    # nikto + nmap take the bare host, nikto flips to -ssl on https
    assert "shop.example.com" in cmds["nikto"] and "-ssl" in cmds["nikto"]
    assert cmds["nmap"].endswith("shop.example.com")


def test_nuclei_tags_include_tech():
    nuclei = next(c for c in build_commands(_wp_node()) if c["id"] == "nuclei")
    assert "wordpress" in nuclei["command"]      # tech-specific tag folded in
    assert "-tags " in nuclei["command"] and "-t " not in nuclei["command"]


def test_wordpress_gets_a_tech_row():
    cmds = build_commands(_wp_node())
    tech = [c for c in cmds if c["id"] == "tech"]
    assert len(tech) == 1
    # wpscan when installed, else a nuclei fallback — either way it targets the host
    assert "shop.example.com" in tech[0]["command"]
    assert tech[0]["tool"] in ("wpscan", "nuclei")


def test_no_tech_row_for_unmapped_stack():
    plain = Node("api.example.com", NodeType.HOST, data={
        "scheme": "https", "technologies": ["nginx"], "server": "nginx"})
    # nginx is not in TECH_TOOL → no bonus row (nginx maps to nuclei tags only via the generic row)
    assert not any(c["id"] == "tech" for c in build_commands(plain))


def test_http_scheme_drops_ssl_flag():
    n = Node("plain.example.com", NodeType.HOST, data={"scheme": "http", "technologies": []})
    nikto = next(c for c in build_commands(n) if c["id"] == "nikto")
    assert "-ssl" not in nikto["command"]


def test_default_command_flags():
    # The operator-reviewed default flag set for each per-host scan command (host_scan.py).
    cmds = {c["id"]: c["command"] for c in build_commands(_wp_node())}
    assert "-timeout 8 -retries 1 -c 5 -rl 25 -silent -nc -duc" in cmds["nuclei"]
    assert "-t 8 -rate 20" in cmds["ffuf"] and "-maxtime" not in cmds["ffuf"]
    assert "--rate-limit 10 --timeout 15" in cmds["feroxbuster"]
    assert "-s 200,204,301,302,307,401,403,500 --auto-bail --thorough" in cmds["feroxbuster"]
    assert "-C 404,403" not in cmds["feroxbuster"]                    # keep-list supersedes drop-list
    assert "-nointeractive -no404 -maxtime 15m" in cmds["nikto"] and "-Tuning" not in cmds["nikto"]


def test_default_commands_are_lint_clean():
    # Every generated default must pass the command linter (flags documented in skills/*.md), so
    # the Scan panel never shows a spurious "flag not in the local reference" warning.
    from src.safeguards.command_lint import lint_command
    for c in build_commands(_wp_node()):
        if c["tool"] == "nmap":
            continue                                                  # nmap template is display-only
        issues = [i for i in lint_command(c["command"]) if "not in the local reference" in i]
        assert not issues, f"{c['id']}: {issues}"


def test_scan_switch_flags_are_documented():
    # The Scan-panel toggle chips (frontend SCAN_SWITCHES) must offer only documented flags, so
    # flipping one never surfaces a "flag not in the local reference" lint warning. Keep this list
    # in sync with SCAN_SWITCHES in ActiveFunnelPanel.tsx.
    from src.safeguards.command_lint import lint_command
    cases = {
        "nuclei -u https://h -tags cve": ["-silent", "-nc", "-duc", "-jsonl"],
        "ffuf -u https://h/FUZZ -w /tmp/w.txt -mc 200": ["-r", "-ac"],
        "feroxbuster -u https://h -w /tmp/w.txt": ["--thorough", "--auto-bail", "--no-recursion", "-r", "-k"],
        "nikto -h h -port 443": ["-nointeractive", "-no404", "-ssl"],
        "wpscan --url https://h": ["--random-user-agent"],
    }
    for base, flags in cases.items():
        for f in flags:
            issues = [i for i in lint_command(f"{base} {f}") if "not in the local reference" in i]
            assert not issues, f"{base} + {f}: {issues}"


def test_node_context_shape():
    ctx = node_context(_wp_node())
    assert ctx["host"] == "shop.example.com"
    assert ctx["scheme"] == "https"
    assert ctx["technologies"] == ["WordPress", "PHP", "Apache"]
    assert ctx["shodan_cves"] == ["CVE-2021-1234"]
    assert ctx["open_ports"] == [{"port": 443, "service": "https", "version": "Apache 2.4"}]
    assert ctx["url"] == "https://shop.example.com"
