from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from ce2t.exceptions import ConfigurationError


class AuthMethod(StrEnum):
    PASSWORD = "password"  # noqa: S105 - authentication mode, not a credential
    NTLM_HASH = "ntlm_hash"
    KERBEROS = "kerberos"


_EMPTY_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
_NTLM_HASH = re.compile(r"(?:([0-9a-f]{32})?:)?([0-9a-f]{32})", re.IGNORECASE)


def normalize_ntlm_hash(secret: str) -> str:
    """Return LM:NT for an LM:NT, :NT or bare NT hash: the one form every transport parses."""
    match = _NTLM_HASH.fullmatch(secret.strip())
    if match is None:
        raise ConfigurationError(
            "The hash must be NT, :NT or LM:NT, each part 32 hexadecimal characters"
        )
    return f"{match[1] or _EMPTY_LM_HASH}:{match[2]}"


@dataclass(slots=True)
class CredentialMaterial:
    username: str
    secret: str = field(repr=False)
    method: AuthMethod = AuthMethod.PASSWORD
    # For Kerberos, secret is a ccache path or base64:<data>; kdc_host selects the KDC for RPC.
    kdc_host: str = ""

    def clear(self) -> None:
        self.secret = ""


@dataclass(frozen=True, slots=True)
class ConnectionSettings:
    dc_ip: str
    dc_host_name: str
    domain: str
    use_ldaps: bool = True
    verify_tls: bool = True
    ca_file: Path | None = None
    connect_timeout: float = 10.0
    page_size: int = 500

    def validate(self) -> None:
        required = [
            ("DC_IP", self.dc_ip),
            ("DOMAIN", self.domain),
        ]
        if self.use_ldaps:
            required.append(("DC_HOST_NAME", self.dc_host_name))
        missing = [
            name
            for name, value in required
            if not value.strip()
        ]
        if missing:
            raise ConfigurationError(f"Missing connection settings: {', '.join(missing)}")
        if self.use_ldaps and self.ca_file is not None and not self.ca_file.is_file():
            raise ConfigurationError("Configured CA_TLS_CERT does not exist or is not a file")
