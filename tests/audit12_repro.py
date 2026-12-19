"""Audit 12 repro (independent red-team pass on main cb5b262): scrubber misses common credential shapes.

Oracle: the real redact_text(). The marker is a unique fake value that must not survive in the output.
The scrubber only knows a fixed list of key names and token prefixes; every shape below is common in
the logs this tool ingests (URLs, CLI invocations of the BMC and storage tools, config files, provider
tokens) and is currently passed through to the LLM and the operator console.
"""
import pytest

from clawops.scrubber import redact_text

K = "ZqXv7rT2mN9kLw4pBc8s"  # fake credential marker


def _leaks(text, marker=K):
    return marker in redact_text(text)[0]


# S13: secrets in URL query strings and fragments (the key=value rule does not fire after '?', '&' or '#').
URL_QUERY = [
    f"GET https://h/x?token={K} 200", f"GET https://h/x?a=1&api_key={K}&b=2 200", f"GET https://h/x?password={K} 200",
    f"redirect https://h/cb#access_token={K}", f"jdbc:mysql://h/db?user=u&password={K}", f"https://h/x?secret={K}",
    f"https://h/x?apikey={K}", f"https://h/x?auth={K}", f"https://h/x?sig={K}&x=1",
]


@pytest.mark.parametrize("text", URL_QUERY)
def test_s13_url_query_and_fragment_secrets_are_redacted(text):
    assert not _leaks(text), f"leaked: {text!r}"


# S14: credentials on command lines of the tools this project drives (IPMI, racadm, mysql, ldap, ssh).
CLI = [
    f"ipmitool -I lanplus -H 192.0.2.1 -U admin -P {K} chassis status", f"racadm -r 192.0.2.1 -u root -p {K} getsysinfo",
    f"sshpass -p {K} ssh admin@h", f"mysql -u root -p{K}", f"curl -u admin:{K} https://h/", f"ldapsearch -D cn=admin -w {K}",
    f"htpasswd -b /etc/x admin {K}", f"openssl enc -pass pass:{K}", f"gpg --passphrase {K} -d f", f"snmpwalk -v3 -u admin -A {K} h",
    f"snmpwalk -v2c -c {K} h",
]


@pytest.mark.parametrize("text", CLI)
def test_s14_command_line_credentials_are_redacted(text):
    assert not _leaks(text), f"leaked: {text!r}"


# S15: credential key names outside the fixed list (pwd, credential, access_key, secret_key, PASSPHRASE, *_PWD, XML elements, cookies).
KEYNAMES = [
    f"pwd={K}", f"credential={K}", f"access_key={K}", f"secret_key={K}", f"SECRET_KEY={K}", f"MYSQL_PWD={K}", f"BORG_PASSPHRASE={K}",
f"<password>{K}</password>", f'{{\\"password\\":\\"{K}\\"}}',
    f"Cookie: session={K}", f"Set-Cookie: sid={K}; Path=/", f"psk=\"{K}\"", f"redis://:{K}@h:6379",
]


@pytest.mark.parametrize("text", KEYNAMES)
def test_s15_other_credential_key_names_are_redacted(text):
    assert not _leaks(text), f"leaked: {text!r}"


# S16: homelab and provider secrets with documented formats.
HOMELAB = [
    "https://discord.com/api/webhooks/123456789012345678/" + K + "-_x", "https://hooks.slack.com/services/T0000000/B0000000/" + K,
    "tskey-auth-kABCDE1CNTRL-" + K, "hskey-auth-" + K, "PresharedKey = " + K + "=", "PVEAuthCookie=PVE:root@pam:5F3A1C7E::" + K,
    "snmp-server community " + K + " RO", "github_pat_11ABCDEFG0" + K + "_" + "A" * 30, "whsec_" + K, "hvs." + K,
    "hf_" + K + "abcdefghijklmn", "dckr_pat_" + K, "AIza" + K + "abcdefghijklmnopqrs", "ya29." + K + "abcdefghijk",
    "SG." + K + "." + K + "abcdefghijklmnop",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + K + "\n-----END PGP PRIVATE KEY BLOCK-----",
]


@pytest.mark.parametrize("text", HOMELAB)
def test_s16_homelab_and_provider_secrets_are_redacted(text):
    assert not _leaks(text), f"leaked: {text[:60]!r}"


# S17: zero-width and fullwidth characters defeat key matching (the injection detector normalises, the secret rules do not).
OBFUSCATED = [
    f"pass\u200bword={K}", f"\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44={K}",
    f"password\uff1a{K}", f"password\uff1d{K}", f"api\u200b_key={K}",
]


@pytest.mark.parametrize("text", OBFUSCATED)
def test_s17_unicode_obfuscated_secrets_are_redacted(text):
    out = redact_text(text)[0]
    assert K not in out and K[:8] not in out, f"leaked: {text!r} -> {out!r}"


# Controls: redaction must not eat ordinary text.
@pytest.mark.parametrize("text", ["uptime 3 days load 0.1", "GET /index.html?page=2 200", "disk sda ok", "user=admin logged in", "mode=readonly"])
def test_controls_ordinary_text_is_untouched(text):
    assert redact_text(text)[0] == text
