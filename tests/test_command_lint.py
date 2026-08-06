"""Tests for the post-generation command linter (src/safeguards/command_lint).

Guards the two properties that justify shipping it: it does NOT false-flag
valid commands (0% FP on a varied set) and it DOES catch hallucinated flags,
unresolved placeholders, and obvious wrong-value syntax.
"""
from src.safeguards.command_lint import lint_command, lint_output

VALID = [
    "nmap -sV -sC -p 22,80,443 10.0.0.1",
    "nmap -A -T4 10.0.0.1",
    "nmap -sU --top-ports 100 10.0.0.1",
    "gobuster dir -u http://10.0.0.1 -w /usr/share/wordlists/dirb/common.txt",
    "ffuf -u http://10.0.0.1/FUZZ -w wl.txt -mc 200",
    "hydra -l admin -P pass.txt ssh://10.0.0.1",
    "nikto -h http://10.0.0.1",
    "enum4linux -a 10.0.0.1",
    "wpscan --url http://10.0.0.1 --enumerate u",
    "wpscan --url http://10.0.0.1/ --enumerate vp,vt,u --ignore-main-redirect --force --no-banner -f cli-no-color",
    "sqlmap -u http://10.0.0.1/?id=1 --batch --dbs",
    "masscan -p1-65535 10.0.0.1 --rate 1000",
    "amass enum -passive -d example.com",
]

HALLUCINATED_FLAG = [
    "nmap -sZ 10.0.0.1",
    "gobuster --turbo dir -u http://10.0.0.1",
    "hydra --crack-everything 10.0.0.1",
    "nikto --pwn http://10.0.0.1",
    "ffuf --magic -u http://10.0.0.1/FUZZ",
]

PLACEHOLDERS = [
    "nmap -p <open_ports> 10.0.0.1",
    "hydra -l admin -P {wordlist} ssh://10.0.0.1",
    "nmap -sV TARGET_IP",
]


def test_valid_commands_are_clean():
    for cmd in VALID:
        assert lint_command(cmd) == [], f"false positive on: {cmd}"


def test_hallucinated_flags_flagged():
    for cmd in HALLUCINATED_FLAG:
        assert lint_command(cmd), f"missed hallucinated flag in: {cmd}"


def test_placeholders_flagged():
    for cmd in PLACEHOLDERS:
        assert any("placeholder" in i for i in lint_command(cmd)), cmd


def test_curl_format_specifier_not_a_placeholder():
    # curl's -w "%{http_code}" (and shell ${VAR}) are real syntax, not invented placeholders.
    assert not any("placeholder" in i for i in
                   lint_command('curl -s -o /dev/null -w "%{http_code}" https://t'))
    assert not any("placeholder" in i for i in lint_command("gobuster dir -u https://t -o ${OUT}"))
    # a genuine {brace} placeholder is still caught
    assert any("placeholder" in i for i in lint_command("ffuf -u http://t/FUZZ -w {wordlist}"))


def test_nmap_port_wrong_value_flagged():
    assert any("-p" in i for i in lint_command("nmap -p TNTP 10.0.0.1"))


def test_nuclei_t_with_tags_flagged():
    # -t restricts the pool that -tags filters → narrows the scan; flag the combo.
    bad = "nuclei -u https://grafana.com/ -tags grafana -t /http/cve -jsonl -o g.jsonl -silent"
    assert any("-tags" in i and "-t" in i for i in lint_command(bad))
    # each alone is fine
    assert not any("filters within it" in i
                   for i in lint_command("nuclei -u https://x/ -tags grafana -jsonl -o o.jsonl"))
    assert not any("filters within it" in i
                   for i in lint_command("nuclei -u https://x/ -t http/cves/ -jsonl -o o.jsonl"))


def test_attached_numeric_short_flags_are_valid():
    # compact nmap forms: -p445, -T4 are valid even if the exact token isn't in docs
    assert lint_command("nmap -sS -p445 10.0.0.1") == []
    assert lint_command("nmap -T4 -p- 10.0.0.1") == []


def test_unknown_tool_is_not_judged():
    # not in tools/ — we only placeholder-check, never flag its flags
    assert lint_command("kubectl get pods --all-namespaces") == []


def test_lint_output_extracts_cmd_blocks():
    text = "intro\n:::cmd\nnmap -sZ 10.0.0.1\n:::\noutro"
    res = lint_output(text)
    assert res and res[0][0] == "nmap -sZ 10.0.0.1" and res[0][1]


# ── httpx → httpx-toolkit alias (Layer 1) ────────────────────────────────────
def test_bare_httpx_is_flagged_as_the_wrong_binary():
    issues = lint_command("httpx -u https://example.com -json -cdn")
    assert any("httpx-toolkit" in i for i in issues)


def test_httpx_flags_validate_against_the_toolkit_doc_after_aliasing():
    # -u/-json/-cdn are documented for httpx-toolkit, so ONLY the rename advisory fires —
    # no false "flag not in reference" for a valid command.
    issues = lint_command("httpx -u https://example.com -json -cdn")
    assert len(issues) == 1 and "httpx-toolkit" in issues[0]


# ── wordlist-path existence (ffuf / feroxbuster / dirb / gobuster) ────────────
# The accuracy guarantee: a -w/--wordlist path that doesn't exist on disk is caught, so a
# scan never fails at launch on a missing wordlist. Hermetic via tmp_path — a real dir with
# a real file — so the check's "parent exists, file missing" logic is exercised without
# depending on the host's installed wordlists.
def _wl_issues(cmd):
    return [i for i in lint_command(cmd) if "wordlist" in i.lower() and "does not exist" in i]


def test_existing_wordlist_path_is_clean(tmp_path):
    wl = tmp_path / "real.txt"
    wl.write_text("admin\nlogin\n")
    assert _wl_issues(f"ffuf -u http://x/FUZZ -w {wl} -mc 200") == []


def test_missing_wordlist_in_existing_dir_is_flagged(tmp_path):
    missing = tmp_path / "nope.txt"          # dir exists, file does not → high-confidence flag
    assert _wl_issues(f"ffuf -u http://x/FUZZ -w {missing}")


def test_feroxbuster_long_flag_missing_wordlist_flagged(tmp_path):
    missing = tmp_path / "gone.txt"
    assert _wl_issues(f"feroxbuster -u http://x --wordlist {missing}")


def test_dirb_positional_missing_wordlist_flagged(tmp_path):
    missing = tmp_path / "absent.txt"
    assert _wl_issues(f"dirb http://x {missing}")


def test_dirb_output_file_is_not_mistaken_for_wordlist(tmp_path):
    # dirb's wordlist is the 2nd positional arg; a `-o <output>.txt` that doesn't exist yet
    # must NOT be flagged as a missing wordlist (regression: it was, when any .txt matched).
    wl = tmp_path / "real.txt"
    wl.write_text("a\n")
    out = tmp_path / "does_not_exist_yet.txt"
    assert _wl_issues(f"dirb http://x {wl} -r -S -o {out}") == []


def test_scanner_output_flag_txt_not_flagged(tmp_path):
    # ffuf/-o and similar output paths ending in .txt are outputs, not wordlists.
    wl = tmp_path / "real.txt"
    wl.write_text("a\n")
    out = tmp_path / "results_pending.txt"
    assert _wl_issues(f"ffuf -u http://x/FUZZ -w {wl} -o {out}") == []


def test_missing_dir_is_not_judged():
    # Parent dir doesn't exist at all → could just be a different host / hermetic CI, so we
    # stay silent rather than false-flag a path that's valid elsewhere.
    assert _wl_issues("ffuf -u http://x/FUZZ -w /no_such_dir_xyz/list.txt") == []


def test_ffuf_keyword_suffix_stripped(tmp_path):
    wl = tmp_path / "real.txt"
    wl.write_text("a\n")
    assert _wl_issues(f"ffuf -u http://x/FUZZ -w {wl}:FUZZ") == []


def test_fuzz_placeholder_path_ignored():
    assert _wl_issues("ffuf -u http://x -w /some/dir/FUZZ.txt") == []
