from __future__ import annotations

import hashlib
import re

from ce2t.models import (
    CertificateAuthority,
    EndpointAuthType,
    EndpointProtocol,
    EnrollmentEndpoint,
)

ENROLLMENT_SERVER = re.compile(r"^(?P<metadata>\d{3,})(?::)?(?P<url>https?://\S+)$", re.IGNORECASE)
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
                match = ENROLLMENT_SERVER.fullmatch(raw_value.strip())
                if match is None:
                    errors.append(
                        f"Enrollment endpoint metadata could not be normalized for {authority.name}"
                    )
                    continue
                metadata = match.group("metadata")
                priority_text, auth_text, renewal_text = metadata[:-2], metadata[-2], metadata[-1]
                url = match.group("url")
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
