"""CLI for sec-ssrf-guard."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import SsrfBlocked, validate_url


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-ssrf-guard", description="Validate a URL against SSRF destinations."
    )
    p.add_argument("url")
    p.add_argument("--https-only", action="store_true")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    schemes = ("https",) if args.https_only else ("https", "http")
    try:
        result = validate_url(args.url, allowed_schemes=schemes)
        print(
            json.dumps(result, indent=2)
            if args.json
            else f"allowed {result['host']} {result['ips']}"
        )
        return 0
    except SsrfBlocked as exc:
        print(
            json.dumps({"blocked": str(exc)}) if args.json else f"blocked: {exc}", file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
