import ssl
from pathlib import Path

import httpx

from .exceptions import ConfigurationError


def tls_context(bundle: Path | None) -> ssl.SSLContext:
    if bundle is None:
        ctx = httpx.create_ssl_context(verify=True, trust_env=False)
    else:
        try:
            ctx = ssl.create_default_context(cafile=str(bundle))
        except (OSError, ValueError):
            raise ConfigurationError("Cannot load UNIFI_CA_BUNDLE") from None
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.hostname_checks_common_name = False
    return ctx
