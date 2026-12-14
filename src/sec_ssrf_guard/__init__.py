"""SSRF URL guard."""

from .core import SsrfBlocked, default_resolver, is_safe_url, validate_url

__version__ = "0.1.0"
__all__ = ["SsrfBlocked", "default_resolver", "is_safe_url", "validate_url"]
