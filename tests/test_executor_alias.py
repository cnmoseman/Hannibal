"""Runtime binary-alias in the command executor (Layer 2).

On Kali bare `httpx` is the Python HTTP library; the recon prober is `httpx-toolkit`. The
executor rewrites the EXECUTED string (audit keeps the original) so a generated `httpx …`
command actually runs. The PD binary resolution is mocked so these run anywhere.
"""
import src.safeguards.executor as ex
import src.osint.active_funnel.tech_detect as td


def _pd(monkeypatch, path):
    monkeypatch.setattr(td, "_resolve_binary", lambda: path)


def test_leading_httpx_is_aliased_to_httpx_toolkit(monkeypatch):
    _pd(monkeypatch, "/usr/bin/httpx-toolkit")
    out, note = ex._alias_binaries("httpx -u https://example.com -json")
    assert out == "httpx-toolkit -u https://example.com -json"
    assert "httpx-toolkit" in note


def test_httpx_after_a_pipe_is_aliased(monkeypatch):
    _pd(monkeypatch, "/usr/bin/httpx-toolkit")
    out, _ = ex._alias_binaries("cat subs.txt | httpx -silent -cdn")
    assert out == "cat subs.txt | httpx-toolkit -silent -cdn"


def test_httpx_in_a_url_or_arg_is_left_alone(monkeypatch):
    _pd(monkeypatch, "/usr/bin/httpx-toolkit")
    # httpx appears only inside the target URL — must NOT be rewritten.
    out, note = ex._alias_binaries("curl -s https://httpx.example.com/-x")
    assert out == "curl -s https://httpx.example.com/-x" and note == ""


def test_already_httpx_toolkit_is_untouched(monkeypatch):
    _pd(monkeypatch, "/usr/bin/httpx-toolkit")
    cmd = "httpx-toolkit -l subs.txt -json"
    out, note = ex._alias_binaries(cmd)
    assert out == cmd and note == ""


def test_noop_when_pd_binary_not_installed(monkeypatch):
    _pd(monkeypatch, None)
    out, note = ex._alias_binaries("httpx -u https://example.com")
    assert out == "httpx -u https://example.com" and note == ""


def test_noop_when_bare_httpx_is_itself_the_pd_binary(monkeypatch):
    # A box where `httpx` on PATH already IS ProjectDiscovery's Go binary → nothing to fix.
    _pd(monkeypatch, "/usr/bin/httpx")
    out, note = ex._alias_binaries("httpx -u https://example.com")
    assert out == "httpx -u https://example.com" and note == ""


def test_build_command_applies_the_alias(monkeypatch):
    _pd(monkeypatch, "/usr/bin/httpx-toolkit")
    out = ex._build_command("httpx -json -l subs.txt")[0]
    # aliased to the real binary AND (as a UA-leaking prober) given a browser UA
    assert out.startswith("httpx-toolkit ") and "-json -l subs.txt" in out
    assert '-H "User-Agent: Mozilla/5.0' in out


def test_sudo_httpx_keeps_sudo_and_aliases(monkeypatch):
    _pd(monkeypatch, "/usr/bin/httpx-toolkit")
    out, _ = ex._build_command("sudo httpx -u https://example.com")
    assert out.startswith("sudo -S -p ''") and "httpx-toolkit" in out


# ── scanner User-Agent injection (nikto/ffuf default UA fingerprints the traffic) ──

def test_nikto_gets_browser_ua_and_note_matches():
    cmd, note = ex._build_command("nikto -h target.local -port 80")
    assert '-useragent "' in cmd and "Mozilla/5.0" in cmd
    # The audit note must name the EXACT UA that went into the executed command.
    injected_ua = cmd.split('-useragent "', 1)[1].split('"', 1)[0]
    assert injected_ua in note and note.startswith("[note]")


def test_ffuf_gets_user_agent_header():
    cmd, note = ex._build_command("ffuf -u http://t/FUZZ -w wl.txt")
    assert '-H "User-Agent: Mozilla/5.0' in cmd and "ffuf →" in note


def test_feroxbuster_gets_browser_ua():
    cmd, note = ex._build_command("feroxbuster -u http://target/FUZZ")
    assert '-a "Mozilla/5.0' in cmd and "feroxbuster →" in note


def test_wpscan_gets_browser_ua():
    cmd, note = ex._build_command("wpscan --url https://target --enumerate vp,vt,u")
    assert '--user-agent "Mozilla/5.0' in cmd and "wpscan →" in note


def test_wpscan_self_random_ua_is_respected():
    # wpscan's own --random-user-agent (and an explicit --user-agent) already sets a UA,
    # so the executor must not add a second one.
    rua = "wpscan --url https://target --enumerate vp --random-user-agent"
    assert ex._build_command(rua) == (rua, "")
    ua = 'wpscan --url https://target --user-agent "Mine/1.0"'
    assert ex._build_command(ua) == (ua, "")


def test_curl_gets_browser_ua():
    cmd, note = ex._build_command("curl -s https://target/api")
    assert '-A "Mozilla/5.0' in cmd and "curl →" in note
    ua = 'curl -A "Mine/1.0" https://target'
    assert ex._build_command(ua) == (ua, "")            # operator UA respected


def test_wget_gets_browser_ua():
    cmd, note = ex._build_command("wget https://target/file.zip")
    assert '-U "Mozilla/5.0' in cmd and "wget →" in note
    ua = "wget --user-agent=Mine https://target"
    assert ex._build_command(ua) == (ua, "")


def test_sqlmap_gets_browser_ua_and_random_agent_respected():
    cmd, note = ex._build_command("sqlmap -u https://target/p?id=1 --batch")
    assert '--user-agent "Mozilla/5.0' in cmd and "sqlmap →" in note
    ra = "sqlmap -u https://target/p?id=1 --random-agent"   # sqlmap self-randomises → leave alone
    assert ex._build_command(ra) == (ra, "")


def test_operator_supplied_ua_is_respected():
    cmd, note = ex._build_command('nikto -h t -useragent "CustomUA/1.0"')
    assert cmd == 'nikto -h t -useragent "CustomUA/1.0"' and note == ""
    cmd2, note2 = ex._build_command('ffuf -u http://t/FUZZ -H "User-Agent: Mine" -w wl')
    assert note2 == "" and cmd2.count("User-Agent") == 1
    # feroxbuster accepts both short (-a) and long (--user-agent) forms; neither
    # should get a second UA injected.
    fx1 = 'feroxbuster -u http://t -a "Mine/1.0"'
    assert ex._build_command(fx1) == (fx1, "")
    fx2 = 'feroxbuster -u http://t --user-agent "Mine/1.0"'
    assert ex._build_command(fx2) == (fx2, "")


def test_non_scanner_command_gets_no_ua_note():
    assert ex._build_command("nmap -sV 10.0.0.1") == ("nmap -sV 10.0.0.1", "")


import shlex


def test_nmap_scripts_get_http_useragent_valid_shell():
    cmd, note = ex._build_command("nmap -sV --script http-enum target")
    assert "nmap →" in note
    toks = shlex.split(cmd)                             # raises if the quoting is invalid
    sa = toks[toks.index("--script-args") + 1]          # must be ONE argv token
    assert sa.startswith("http.useragent=") and "Mozilla/5.0" in sa


def test_nmap_portscan_only_untouched():
    assert ex._build_command("nmap -sV -p80 10.0.0.1") == ("nmap -sV -p80 10.0.0.1", "")


def test_nmap_existing_useragent_respected():
    c = "nmap --script http-title --script-args http.useragent=Foo t"
    assert ex._build_command(c) == (c, "")


def test_nmap_merges_into_existing_script_args():
    cmd, _ = ex._build_command('nmap --script http-title --script-args "user=x" t')
    sa = shlex.split(cmd)[shlex.split(cmd).index("--script-args") + 1]
    assert sa.startswith("user=x,http.useragent=")      # merged, not clobbered


# ── extended UA injection: every UA-taking tool a command-mode reply can recommend ──

def _ua_of(cmd):
    """The injected UA value from a -H User-Agent / -a / -useragent / -U flag, or None."""
    import re as _re
    m = (_re.search(r'User-Agent:\s*([^"\']+)', cmd)
         or _re.search(r'-(?:a|useragent|U)\s+"([^"]+)"', cmd))
    return m.group(1).strip() if m else None


def test_header_style_tools_get_ua_valid_shell():
    for tool, cmd in [
        ("nuclei", "nuclei -u https://t -tags cve"),
        ("httpx-toolkit", "httpx-toolkit -u https://t -tech-detect"),
        ("wfuzz", "wfuzz -c -w wl.txt https://t/FUZZ"),
    ]:
        out, note = ex._build_command(cmd)
        assert f"{tool} →" in note
        assert '-H "User-Agent: Mozilla/5.0' in out
        shlex.split(out)                                 # must be valid shell


def test_whatweb_gets_dash_U_ua():
    out, note = ex._build_command("whatweb https://t")
    assert '-U "Mozilla/5.0' in out and "whatweb →" in note
    shlex.split(out)


def test_gobuster_ua_goes_after_the_subcommand():
    out, note = ex._build_command("gobuster dir -u https://t -w wl.txt")
    toks = shlex.split(out)
    assert toks[:2] == ["gobuster", "dir"]              # subcommand still immediately follows
    assert "-a" in toks and (toks[toks.index("-a") + 1]).startswith("Mozilla/5.0")
    assert "gobuster →" in note


def test_dirb_ua_appended_after_positionals():
    out, note = ex._build_command("dirb https://t /usr/share/dirb/wordlists/common.txt")
    toks = shlex.split(out)
    assert toks[1] == "https://t"                        # URL stays the first positional
    assert toks[-2] == "-a" and toks[-1].startswith("Mozilla/5.0")
    assert "dirb →" in note


def test_new_tools_respect_operator_ua():
    for cmd in [
        'gobuster dir -a "Mine/1.0" -u https://t -w wl',
        'whatweb -U "Mine/1.0" https://t',
        'nuclei -u https://t -H "User-Agent: Mine/1.0"',
        'dirb https://t wl -a "Mine/1.0"',
    ]:
        assert ex._build_command(cmd) == (cmd, "")
