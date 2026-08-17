from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from ce2t.exceptions import ConfigurationError


class AuthMethod(StrEnum):
    PASSWORD = "password"  # noqa: S105 - authentication mode, not a credential
    NTLM_HASH = "ntlm_hash"


@dataclass(slots=True)
class CredentialMaterial:
    username: str
    secret: str = field(repr=False)
    method: AuthMethod = AuthMethod.PASSWORD

    def clear(self) -> None:
        self.secret = ""


@dataclass(frozen=True, slots=True)
class ConnectionSettings:
    target: str
    server_name: str
    domain: str
    use_ldaps: bool = True
    verify_tls: bool = True
    ca_file: Path | None = None
    connect_timeout: float = 10.0
    page_size: int = 500

    def validate(self) -> None:
        missing = [
            name
            for name, value in (
                ("TARGET", self.target),
                ("SERVER_NAME", self.server_name),
                ("DOMAIN", self.domain),
            )
            if not value.strip()
        ]
        if missing:
            raise ConfigurationError(f"Missing connection settings: {', '.join(missing)}")
        if not self.use_ldaps:
            raise ConfigurationError(
                "Stage 2 requires LDAPS; plaintext LDAP without signing/sealing is disabled"
            )
        if self.ca_file is not None and not self.ca_file.is_file():
            raise ConfigurationError("Configured CA_FILE does not exist or is not a file")
