# sec-ssrf-guard

URL validator blocking private, loopback, link-local, IPv6-mapped, and cloud-metadata IPs before outbound fetches.
Built with Python for application security and software supply-chain safety, it is designed to run locally and be exercised entirely offline in tests.

## Problem

User-controlled URLs can reach internal services and metadata endpoints. This guard validates scheme, credentials, host, and every resolved IP (including IPv4-mapped IPv6) before requests run.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Validate a URL:

```bash
sec-ssrf-guard https://example.com --json
sec-ssrf-guard http://169.254.169.254/latest/meta-data/; echo exit:$?
```

3. Python API:

```python
from sec_ssrf_guard import validate_url

print(validate_url("https://example.com"))
```

## Architecture

Validation rejects non-HTTP schemes, embedded credentials, localhost/metadata hostnames, and any resolved address that is private/loopback/link-local/multicast/reserved/unspecified. IPv4-mapped IPv6 addresses are unwrapped before checks.

## Usage

CLI flags: positional `url`, `--https-only`, and `--json`. Blocked URLs exit `2`.

## License

Apache-2.0. See [LICENSE](LICENSE).
