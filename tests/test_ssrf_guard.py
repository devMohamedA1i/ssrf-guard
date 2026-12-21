import pytest

from sec_ssrf_guard import SsrfBlocked, is_safe_url, validate_url
from sec_ssrf_guard.cli import main


def resolver(host):
    return {"example.com": ["93.184.216.34"], "internal.test": ["192.168.1.10"]}[host]


def test_public_allowed():
    assert validate_url("https://example.com/path", resolver=resolver)["ips"] == ["93.184.216.34"]
    assert is_safe_url("https://example.com", resolver=resolver)


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://localhost/admin",
        "http://[::ffff:10.0.0.1]/",
        "https://internal.test/",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
    ],
)
def test_blocked(url):
    with pytest.raises(SsrfBlocked):
        validate_url(url, resolver=resolver)


def test_cli_blocked(capsys):
    assert main(["http://127.0.0.1:8080/admin", "--json"]) == 2
    assert "blocked" in capsys.readouterr().err.lower()


def test_blocks_cgnat_and_sitelocal_literals():
    from sec_ssrf_guard.core import is_safe_url

    for url in (
        "http://100.64.0.1/",
        "http://100.100.100.200/",
        "http://[fec0::1]/",
        "http://[::ffff:100.100.100.200]/",
    ):
        assert is_safe_url(url) is False


def test_blocks_hostname_resolving_to_cgnat_or_sitelocal():
    from sec_ssrf_guard.core import is_safe_url

    assert (
        is_safe_url(
            "http://metadata.internal.example/",
            resolver=lambda _: ["100.100.100.200"],
        )
        is False
    )
    assert (
        is_safe_url(
            "http://sitelocal.internal.example/",
            resolver=lambda _: ["fec0::1"],
        )
        is False
    )
