from __future__ import annotations

from ce2t.models import AccessControlEntry, CertificateTemplate, Principal, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_WRITE_PROP,
    GENERIC_ALL,
    GENERIC_WRITE,
    PKI_CERTIFICATE_NAME_FLAG_GUID,
    WRITE_DACL,
    WRITE_OWNER,
)

DANGEROUS_WRITE_MASK = (
    GENERIC_ALL | GENERIC_WRITE | WRITE_DACL | WRITE_OWNER | ADS_RIGHT_DS_WRITE_PROP
)


class ACLAnalyzer:
    """Evaluates normalized DACLs without performing directory queries."""

    @staticmethod
    def find_dangerous_aces(descriptor: SecurityDescriptor) -> tuple[AccessControlEntry, ...]:
        return tuple(
            ace
            for ace in descriptor.dacl
            if ace.allow and not ace.inherit_only and ace.access_mask & DANGEROUS_WRITE_MASK
        )

    @staticmethod
    def has_enroll_right(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.can_enroll(principal.token_sids)

    @staticmethod
    def has_generic_all(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, GENERIC_ALL)

    @staticmethod
    def has_generic_write(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, GENERIC_WRITE)

    @staticmethod
    def has_write_dacl(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, WRITE_DACL)

    @staticmethod
    def has_write_owner(descriptor: SecurityDescriptor, principal: Principal) -> bool:
        return descriptor.has_access(principal.token_sids, WRITE_OWNER)

    @staticmethod
    def has_write_property(
        descriptor: SecurityDescriptor,
        principal: Principal,
        object_type: str | None = None,
    ) -> bool:
        return descriptor.has_access(
            principal.token_sids,
            ADS_RIGHT_DS_WRITE_PROP,
            object_type=object_type,
        )

    @classmethod
    def template_control_rights(
        cls, template: CertificateTemplate, principal: Principal
    ) -> tuple[str, ...]:
        descriptor = template.security_descriptor
        if descriptor is None or not descriptor.access_evidence_complete:
            return ()
        if cls.has_generic_all(descriptor, principal):
            return ("GenericAll",)
        rights: list[str] = []
        if cls.has_write_dacl(descriptor, principal):
            owner = descriptor.owner_sid
            rights.append(
                "Owner (WriteDacl)"
                if owner and owner.upper() in {sid.upper() for sid in principal.token_sids}
                else "WriteDacl"
            )
        if cls.has_write_owner(descriptor, principal):
            rights.append("WriteOwner")
        if cls.has_generic_write(descriptor, principal):
            rights.append("GenericWrite")
        elif cls.has_write_property(descriptor, principal):
            rights.append("WriteProperty (all properties)")
        elif (
            not template.enrollee_supplies_subject()
            and template.client_authentication_enabled()
            and not template.requires_manager_approval()
            and not template.requires_authorized_signatures()
            and descriptor.can_enroll(principal.token_sids)
            and cls.has_write_property(descriptor, principal, PKI_CERTIFICATE_NAME_FLAG_GUID)
            # Without directory schema property-set expansion, an unmatched scoped
            # deny might cover this attribute. Do not confirm this narrow path.
            and not any(
                not ace.allow
                and not ace.inherit_only
                and ace.principal_sid.upper() in {sid.upper() for sid in principal.token_sids}
                and ace.access_mask & (ADS_RIGHT_DS_WRITE_PROP | GENERIC_WRITE | GENERIC_ALL)
                and ace.object_type is not None
                and ace.object_type.casefold() != PKI_CERTIFICATE_NAME_FLAG_GUID
                for ace in descriptor.dacl
            )
        ):
            rights.append("WriteProperty (msPKI-Certificate-Name-Flag -> ESC1)")
        return tuple(rights)
