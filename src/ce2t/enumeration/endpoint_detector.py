from __future__ import annotations

import hashlib
import re

from ce2t.models import (
    CertificateAuthority,
    EndpointAuthType,
    EndpointProtocol,
    EnrollmentEndpoint,
)

ENROLLMENT_SERVER_URL = re.compile(r"https?://\S+", re.IGNORECASE)
ENROLLMENT_SERVER_INTEGER = re.compile(r"\d+", re.ASCII)
# Priority, authentication type, renewal-only flag, URI; trailing fields are not interpreted.
ENROLLMENT_SERVER_FIELDS = 4
AUTH_TYPES = {
    2: EndpointAuthType.KERBEROS,
    4: EndpointAuthType.USERNAME_PASSWORD,
    8: EndpointAuthType.CLIENT_CERTIFICATE,
}


class EnrollmentEndpointDetector:
    """Normalizes directory-published CES endpoints without probing the network."""

    def detect(
        self, authorities: tuple[CertificateAuthority, ...] | list[CertificateAuthority]
    ) -> tuple[tuple[EnrollmentEndpoint, ...], tuple[str, ...]]:
        endpoints: list[EnrollmentEndpoint] = []
        errors: list[str] = []
        for authority in authorities:
            for raw_value in authority.enrollment_server_values:
                fields = _enrollment_server_fields(raw_value)
                if fields is None:
                    errors.append(
                        f"Enrollment endpoint metadata could not be normalized for {authority.name}"
                    )
                    continue
                priority_text, auth_text, renewal_text, url = fields
                protocol = (
                    EndpointProtocol.HTTPS
                    if url.casefold().startswith("https://")
                    else EndpointProtocol.HTTP
                )
                stable_id = hashlib.sha256(
                    f"{authority.stable_id}|{raw_value}".encode()
                ).hexdigest()
                endpoints.append(
                    EnrollmentEndpoint(
                        stable_id=stable_id,
                        ca_id=authority.stable_id,
                        protocol=protocol,
                        url=url,
                        source="msPKI-Enrollment-Servers",
                        priority=int(priority_text),
                        authentication=AUTH_TYPES.get(int(auth_text), EndpointAuthType.UNKNOWN),
                        renewal_only=renewal_text == "1",
                    )
                )
        return (
            tuple(sorted(endpoints, key=lambda item: (item.url.casefold(), item.stable_id))),
            tuple(errors),
        )


def _enrollment_server_fields(raw_value: str) -> tuple[str, str, str, str] | None:
    """Split one msPKI-Enrollment-Servers value into priority, auth type, renewal and URI."""
    fields = [field.strip() for field in raw_value.splitlines()]
    if len(fields) < ENROLLMENT_SERVER_FIELDS:
        return None
    priority, authentication, renewal, url = fields[:ENROLLMENT_SERVER_FIELDS]
    numeric = (priority, authentication, renewal)
    if not all(ENROLLMENT_SERVER_INTEGER.fullmatch(field) for field in numeric):
        return None
    if not ENROLLMENT_SERVER_URL.fullmatch(url):
        return None
    return priority, authentication, renewal, url
