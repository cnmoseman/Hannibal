"""Tests for the post-generation command corrections
(src/safeguards/command_corrections).

Guards the two properties that justify shipping it:
  * Corrections DO fire for the wrong forms the tool audit surfaced.
  * Corrections DO NOT touch correct commands, unrelated tools, or the
    prose/description lines around a :::cmd block.
"""
from src.safeguards.command_corrections import apply, apply_line, apply_with_log


def _wrap(cmd: str, extra: str = "") -> str:
    return f":::cmd\n{cmd}\n{extra}:::" if not extra else f":::cmd\n{cmd}\n{extra}\n:::"


# ---------------------------------------------------------------------------
# Per-tool positive tests
# ---------------------------------------------------------------------------

def test_gobuster_dns_corrected():
    fixed, notes = apply_line("gobuster dns -d example.com -w list.txt")
    assert "--domain example.com" in fixed
    assert "-d example.com" not in fixed
    assert any("gobuster dns" in n for n in notes)


def test_lynis_corrected():
    fixed, notes = apply_line("lynis audit system --remote 10.0.0.1 --ssh-user root")
    assert "audit system remote 10.0.0.1" in fixed
    assert "--remote" not in fixed
    assert "--ssh-user" not in fixed
    assert any("lynis" in n for n in notes)


# ---------------------------------------------------------------------------
# User-Agent quoting — an unquoted UA splits into extra scan targets.
# ---------------------------------------------------------------------------
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36")


def test_whatweb_unquoted_ua_is_quoted_and_target_preserved():
    fixed, notes = apply_line(f"whatweb --user-agent {_UA} http://target.local/")
    assert f'--user-agent "{_UA}"' in fixed
    # The real target survives OUTSIDE the quoted UA (the bug scanned Chrome/151.0.0.0).
    assert fixed.rstrip().endswith("http://target.local/")
    assert any("user-agent" in n for n in notes)


def test_ua_quoting_preserves_trailing_flag_and_target():
    fixed, _ = apply_line(f"whatweb -U {_UA} -a 3 http://t/")
    assert f'-U "{_UA}"' in fixed
    assert "-a 3 http://t/" in fixed


def test_ua_already_in_quoted_header_not_double_quoted():
    # -H 'User-Agent: <UA>' is already one quoted arg; wrapping again would break it.
    original = f"nuclei -H 'User-Agent: {_UA}' -u http://t/"
    fixed, notes = apply_line(original)
    assert fixed == original
    assert notes == []


def test_ua_already_double_quoted_unchanged():
    original = f'curl -A "{_UA}" https://x.test/'
    fixed, notes = apply_line(original)
    assert fixed == original
    assert notes == []


def test_lynis_ssh_first_ordering_corrected():
    fixed, _ = apply_line("lynis audit system --ssh-user root --remote 10.0.0.1")
    assert "audit system remote 10.0.0.1" in fixed
    assert "--ssh-user" not in fixed


def test_theharvester_google_corrected():
    fixed, notes = apply_line("theHarvester -d example.com -b google -l 100")
    assert "-b duckduckgo" in fixed
    assert "-b google" not in fixed
    assert any("theHarvester" in n for n in notes)


def test_reconng_flags_corrected():
    fixed, notes = apply_line("recon-ng -m recon/domains-hosts/hackertarget -o SOURCE=example.com")
    assert "-r resource.rc" in fixed
    assert "-m " not in fixed
    assert "SOURCE=" not in fixed.split("#", 1)[0]
    assert any("recon-ng" in n for n in notes)


def test_azurehound_sp_auth_corrected():
    fixed, notes = apply_line(
        "azurehound -u app-id -p secret --tenant contoso.onmicrosoft.com list users"
    )
    assert "-a app-id -s secret" in fixed
    assert "-u app-id" not in fixed
    assert any("SP auth" in n for n in notes)


def test_azurehound_access_token_corrected():
    fixed, notes = apply_line("azurehound --access-token eyJabc list users --tenant t")
    assert "--jwt eyJabc" in fixed
    assert "--access-token" not in fixed
    assert any("--access-token" in n for n in notes)


def test_azurehound_comma_list_corrected():
    fixed, notes = apply_line("azurehound list users,groups,apps --tenant t")
    assert "list users" in fixed
    assert "users,groups,apps" not in fixed
    assert "comma-list is not supported" in fixed
    assert any("comma-list" in n for n in notes)


def test_azurehound_device_code_not_rewritten_as_sp():
    # No --tenant → this is device-code auth, `-u <username>` is legitimate; don't rewrite.
    fixed, notes = apply_line("azurehound -u me@contoso.com -p pw list users")
    assert fixed == "azurehound -u me@contoso.com -p pw list users"
    assert not any("SP auth" in n for n in notes)


def test_cloudsploit_scan_flag_corrected():
    fixed, notes = apply_line("cloudsploit scan --azure --output file.json")
    assert "./index.js --cloud azure" in fixed
    assert "scan --azure" not in fixed
    assert any("cloudsploit" in n for n in notes)


def test_cloudsploit_node_form_corrected():
    fixed, _ = apply_line("node index.js --aws --console")
    assert "node index.js --cloud aws --console" in fixed


def test_prowler_M_json_corrected():
    fixed, notes = apply_line("prowler aws -M json -o /tmp/out")
    assert "-M json-ocsf" in fixed
    assert any("prowler" in n for n in notes)


def test_prowler_M_json_ocsf_not_double_rewritten():
    # Already correct — must NOT be turned into `json-ocsf-ocsf`.
    fixed, notes = apply_line("prowler aws -M json-ocsf -o /tmp/out")
    assert fixed == "prowler aws -M json-ocsf -o /tmp/out"
    assert notes == []


def test_microburst_blobs_corrected():
    fixed, notes = apply_line("Get-MicroBurstAzureBlobs -Verbose")
    assert "Get-AzStorageKeysREST" in fixed
    assert "MicroBurst" not in fixed
    assert any("microburst" in n for n in notes)


def test_empire_rest_corrected():
    fixed, notes = apply_line("empire --rest --username admin --password pw")
    assert fixed.strip() == "empire server"
    assert any("empire server" in n for n in notes)


def test_empire_client_corrected():
    fixed, _ = apply_line("empire --client")
    assert fixed.strip() == "empire client"


def test_kismet_corrected():
    fixed, notes = apply_line("kismet --no-ncurses -c wlan0mon")
    assert "kismet --no-daemonize -c wlan0mon" == fixed
    assert any("kismet" in n for n in notes)


def test_komiser_configure_corrected():
    fixed, notes = apply_line("komiser configure")
    assert "komiser version" in fixed
    assert "no 'configure' subcommand" in fixed
    assert any("komiser" in n for n in notes)


def test_roadrecon_allgroups_corrected():
    fixed, notes = apply_line("roadrecon gather --all-groups --mfa")
    assert fixed == "roadrecon gather --mfa"
    assert any("roadrecon" in n for n in notes)


def test_scoutsuite_azure_sub_id_corrected():
    fixed, notes = apply_line("scout azure --cli --subscription-id 00000000")
    assert "--subscriptions 00000000" in fixed
    assert "--subscription-id" not in fixed
    assert any("scoutsuite" in n for n in notes)


def test_nosqlmap_attack_corrected():
    fixed, notes = apply_line("nosqlmap --attack http://target/api")
    assert "nosqlmap -t http://target/api" == fixed
    assert any("nosqlmap" in n for n in notes)


def test_powerzure_cmdlets_corrected():
    fixed, notes = apply_line("Get-PowerZureFunctions | Get-AzureADUsers")
    assert "Get-AzureTarget" in fixed
    assert "Get-AzureADUser" in fixed
    assert "PowerZure" not in fixed
    # both notes present
    assert any("Get-PowerZureFunctions -> Get-AzureTarget" in n for n in notes)
    assert any("Get-AzureADUsers -> Get-AzureADUser" in n for n in notes)


def test_powerzure_all_renames_covered():
    """Each cmdlet in the map must actually rewrite."""
    cases = {
        "Get-PowerZureFunctions": "Get-AzureTarget",
        "Get-AzureADUsers": "Get-AzureADUser",
        "Get-AzureServicePrincipals": "Get-AzureADServicePrincipal",
        "Get-AzureAppSecrets": "Get-AzureKeyVaultContent",
        "Get-AzureKeyVaults": "Get-AzureKeyVault",
        "Get-AzureKeyVaultSecrets": "Get-AzureKeyVaultContent",
        "Get-AzureStorageAccounts": "Get-AzureStorageContent",
        "New-AzureBackdoorUser": "New-AzureBackdoor",
        "Invoke-AzureRunbookPrivEsc": "Get-AzureRunbookContent",
    }
    for old, new in cases.items():
        fixed, _ = apply_line(old)
        assert fixed == new, f"{old} did not become {new}, got {fixed!r}"


# ---------------------------------------------------------------------------
# Negative tests — must NOT rewrite
# ---------------------------------------------------------------------------

def test_gobuster_dir_not_touched():
    """`gobuster dir` doesn't accept -d at all; must not fire the dns-subcommand rewrite."""
    cmd = "gobuster dir -u http://target -w list.txt"
    fixed, notes = apply_line(cmd)
    assert fixed == cmd
    assert notes == []


def test_untracked_tool_not_touched():
    """A tool not in the correction table must be returned unchanged."""
    cmd = "nmap -sV target"
    fixed, notes = apply_line(cmd)
    assert fixed == cmd
    assert notes == []


def test_outside_cmd_block_not_touched():
    """Content OUTSIDE :::cmd fences must never be rewritten, even when it
    contains a would-be-corrected substring."""
    text = 'echo "nosqlmap --attack foo" # inline in prose'
    assert apply(text) == text


def test_correct_command_inside_block_unchanged():
    """A :::cmd block whose command is already correct must byte-round-trip."""
    text = ":::cmd\ngobuster dir -u http://target -w /usr/share/wordlists/dirb/common.txt\n:::"
    assert apply(text) == text


def test_apply_leaves_prose_and_description_untouched():
    """Prose surrounding a block and the block's description lines are preserved
    verbatim; ONLY line 1 of the body is corrected."""
    text = (
        "Here is a scan you can run:\n"
        ":::cmd\n"
        "gobuster dns -d example.com -w /wordlists/subs.txt\n"
        "# discovers subdomains of the target\n"
        "# -d used to be domain but check the docs\n"
        ":::\n"
        "Follow up with nmap after."
    )
    corrected, notes = apply_with_log(text)
    # Prose above/below untouched
    assert corrected.startswith("Here is a scan you can run:\n:::cmd\n")
    assert corrected.endswith(":::\nFollow up with nmap after.")
    # Command line rewritten
    assert "gobuster dns --domain example.com -w /wordlists/subs.txt" in corrected
    # Description lines PRESERVED verbatim — even though they mention `-d`
    assert "# discovers subdomains of the target" in corrected
    assert "# -d used to be domain but check the docs" in corrected
    assert any("gobuster dns" in n for n in notes)


def test_sudo_prefix_still_matches_tool():
    fixed, notes = apply_line("sudo kismet --no-ncurses -c wlan0mon")
    assert "--no-daemonize" in fixed
    assert notes


def test_apply_with_log_collects_across_blocks():
    text = (
        ":::cmd\n"
        "kismet --no-ncurses\n"
        ":::\n"
        "then:\n"
        ":::cmd\n"
        "nosqlmap --attack http://t\n"
        ":::"
    )
    _, notes = apply_with_log(text)
    assert any("kismet" in n for n in notes)
    assert any("nosqlmap" in n for n in notes)


def test_apply_empty_and_no_blocks():
    assert apply("") == ""
    assert apply("just some prose, no fences here") == "just some prose, no fences here"


# ---------------------------------------------------------------------------
# Regression tests from the workflow safety audit (must stay fixed)
# ---------------------------------------------------------------------------

def test_gobuster_dns_under_sudo_env_and_abs_path():
    """The dispatcher's _first_binary handles sudo/env/abs paths; the gobuster
    handler must trust that and rewrite regardless of the leading prefix."""
    for prefix in ("sudo ", "env FOO=bar ", "/usr/bin/", "./"):
        cmd = f"{prefix}gobuster dns -d example.com -w list.txt"
        fixed, notes = apply_line(cmd)
        assert "--domain example.com" in fixed, f"prefix {prefix!r} was not fixed: {fixed!r}"
        assert "-d example.com" not in fixed
        assert notes


def test_theharvester_b_comma_list_never_rewritten():
    """`-b google,bing` and `-b bing,google` both declare a valid multi-source
    run — silently rewriting either element of a comma-list mangles the
    operator's declared sources and MUST NOT happen."""
    for cmd in (
        "theHarvester -d example.com -b google,bing -l 100",
        "theHarvester -d example.com -b bing,google -l 100",
        "theHarvester -d example.com -b google,bing,crtsh -l 100",
    ):
        fixed, notes = apply_line(cmd)
        assert fixed == cmd, f"comma-list was mangled: {fixed!r}"
        assert notes == []


def test_azurehound_sp_auth_short_tenant_flag():
    """azurehound accepts `-t <tenant>` as well as `--tenant`; the SP-auth
    guard must trigger on either short or long form so the `-u/-p` -> `-a/-s`
    rewrite still fires when the LLM emits the short tenant flag."""
    fixed, notes = apply_line(
        'azurehound list -u "app-id" -p "secret" -t "target.onmicrosoft.com" -o out.json'
    )
    assert "-a " in fixed and "-s " in fixed, f"SP auth not rewritten: {fixed!r}"
    assert '-u "app-id"' not in fixed
    assert notes


def test_azurehound_device_code_short_flag_not_rewritten():
    """Plain `-u <username>` device-code flow (no tenant flag at all) must
    still NOT be rewritten — the tenant-presence guard is what protects it."""
    cmd = 'azurehound list -u user@target.com -o out.json'
    fixed, notes = apply_line(cmd)
    assert fixed == cmd, f"device-code form was mangled: {fixed!r}"
    assert notes == []


def test_theharvester_b_google_bare_still_fixed():
    """Bare `-b google` (single source, no comma) IS invalid and stays fixed."""
    fixed, notes = apply_line("theHarvester -d example.com -b google -l 100")
    assert "-b duckduckgo" in fixed
    assert notes
