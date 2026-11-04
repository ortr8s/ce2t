from __future__ import annotations

from ce2t.models import AccessControlEntry, CertificateTemplate, Principal, SecurityDescriptor
from ce2t.models.constants import (
    ADS_RIGHT_DS_CREATE_CHILD,
    ADS_RIGHT_DS_WRITE_PROP,
    GENERIC_ALL,
    GENERIC_WRITE,
    PKI_CERTIFICATE_NAME_FLAG_GUID,
    WRITE_DACL,
    WRITE_OWNER,
)

NAME_FLAG_RIGHT = "WriteProperty (msPKI-Certificate-Name-Flag -> ESC1)"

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
    def has_confirmed_property_write(
        cls, descriptor: SecurityDescriptor, principal: Principal, attribute_guid: str
    ) -> bool:
        """WriteProperty on one attribute, confirmed only when no unmatched scoped deny applies.

        Without directory schema property-set expansion, a deny scoped to another GUID might
        be a property set containing this attribute, so such a deny prevents confirmation.
        """
        token = {sid.upper() for sid in principal.token_sids}
        return cls.has_write_property(descriptor, principal, attribute_guid) and not any(
            not ace.allow
            and not ace.inherit_only
            and ace.principal_sid.upper() in token
            and ace.access_mask & (ADS_RIGHT_DS_WRITE_PROP | GENERIC_WRITE | GENERIC_ALL)
            and ace.object_type is not None
            and ace.object_type.casefold() != attribute_guid
            for ace in descriptor.dacl
        )

    @staticmethod
    def has_create_child(
        descriptor: SecurityDescriptor, principal: Principal, child_class: str | None = None
    ) -> bool:
        """CreateChild for all classes, or for one class (schemaIDGUID) when given."""
        return descriptor.has_access(
            principal.token_sids, ADS_RIGHT_DS_CREATE_CHILD, object_type=child_class
        )

    @classmethod
    def object_control_rights(
        cls,
        descriptor: SecurityDescriptor,
        principal: Principal,
        *,
        include_create_child: bool = False,
    ) -> tuple[str, ...]:
        """Effective rights that let the principal take control of a directory object."""
        if not descriptor.access_evidence_complete:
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
        if include_create_child and cls.has_create_child(descriptor, principal):
            rights.append("CreateChild (all child classes)")
        return tuple(rights)

    @classmethod
    def template_control_rights(
        cls, template: CertificateTemplate, principal: Principal
    ) -> tuple[str, ...]:
        descriptor = template.security_descriptor
        if descriptor is None:
            return ()
        rights = cls.object_control_rights(descriptor, principal)
        if not descriptor.access_evidence_complete or not {
            "GenericAll",
            "GenericWrite",
            "WriteProperty (all properties)",
        }.isdisjoint(rights):
            return rights
        if (
            not template.enrollee_supplies_subject()
            and template.client_authentication_enabled()
            and not template.requires_manager_approval()
            and not template.requires_authorized_signatures()
            and descriptor.can_enroll(principal.token_sids)
            and cls.has_confirmed_property_write(
                descriptor, principal, PKI_CERTIFICATE_NAME_FLAG_GUID
            )
        ):
            return rights + (NAME_FLAG_RIGHT,)
        return rights
