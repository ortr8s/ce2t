from __future__ import annotations

from dataclasses import dataclass

from ce2t.models.constants import (
    ANY_PURPOSE_OID,
    CERTIFICATE_REQUEST_AGENT_OID,
    CLIENT_AUTH_OID,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    CT_FLAG_SUBJECT_ALT_REQUIRE_DNS,
    CT_FLAG_SUBJECT_ALT_REQUIRE_UPN,
    NO_SECURITY_EXTENSION,
    PEND_ALL_REQUESTS,
    PKINIT_CLIENT_AUTH_OID,
    SERVER_AUTH_OID,
    SMARTCARD_LOGON_OID,
)
from ce2t.models.security_descriptor import SecurityDescriptor

AUTHENTICATION_OIDS = frozenset(
    {CLIENT_AUTH_OID, PKINIT_CLIENT_AUTH_OID, SMARTCARD_LOGON_OID, ANY_PURPOSE_OID}
)


@dataclass(frozen=True, slots=True)
class CertificateTemplate:
    stable_id: str
    name: str
    display_name: str
    distinguished_name: str
    schema_version: int
    eku_oids: tuple[str, ...]
    application_policy_oids: tuple[str, ...]
    name_flags: int
    enrollment_flags: int
    authorized_signatures_required: int
    security_descriptor: SecurityDescriptor | None
    private_key_flags: int = 0
    minimum_key_size: int = 0
    template_oid: str = ""
    ra_application_policy_oids: tuple[str, ...] = ()
    issuance_policy_oids: tuple[str, ...] = ()
    superseded_template_names: tuple[str, ...] = ()

    def enrollee_supplies_subject(self) -> bool:
        return bool(self.name_flags & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)

    def subject_alt_require_upn(self) -> bool:
        return bool(self.name_flags & CT_FLAG_SUBJECT_ALT_REQUIRE_UPN)

    def subject_alt_require_dns(self) -> bool:
        return bool(self.name_flags & CT_FLAG_SUBJECT_ALT_REQUIRE_DNS)

    def effective_application_policy_oids(self) -> tuple[str, ...]:
        """Return issued-certificate policies using AD CS precedence rules."""
        policies = self.application_policy_oids or self.eku_oids
        return tuple(dict.fromkeys(policies))

    def client_authentication_enabled(self) -> bool:
        return bool(frozenset(self.effective_application_policy_oids()) & AUTHENTICATION_OIDS)

    def server_authentication_enabled(self) -> bool:
        policies = frozenset(self.effective_application_policy_oids())
        return not policies or bool(policies & {SERVER_AUTH_OID, ANY_PURPOSE_OID})

    def requires_manager_approval(self) -> bool:
        return bool(self.enrollment_flags & PEND_ALL_REQUESTS)

    def requires_authorized_signatures(self) -> bool:
        return self.authorized_signatures_required > 0

    def any_purpose_eku(self) -> bool:
        return ANY_PURPOSE_OID in self.effective_application_policy_oids()

    def has_no_eku(self) -> bool:
        return not self.effective_application_policy_oids()

    def certificate_request_agent_enabled(self) -> bool:
        return CERTIFICATE_REQUEST_AGENT_OID in self.effective_application_policy_oids()

    def no_security_extension(self) -> bool:
        return bool(self.enrollment_flags & NO_SECURITY_EXTENSION)
