from dataclasses import replace

from ce2t.models import CertificateTemplate
from ce2t.models.constants import (
    ANY_PURPOSE_OID,
    CERTIFICATE_REQUEST_AGENT_OID,
    CLIENT_AUTH_OID,
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
    NO_SECURITY_EXTENSION,
)


def test_template_flag_methods_are_typed() -> None:
    template = CertificateTemplate(
        stable_id="id",
        name="ESC1",
        display_name="ESC1",
        distinguished_name="CN=ESC1",
        schema_version=2,
        eku_oids=(CLIENT_AUTH_OID,),
        application_policy_oids=(),
        name_flags=CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT,
        enrollment_flags=0,
        authorized_signatures_required=0,
        security_descriptor=None,
    )

    assert template.enrollee_supplies_subject()
    assert template.client_authentication_enabled()
    assert not template.requires_manager_approval()
    assert not template.requires_authorized_signatures()


def test_template_models_future_esc2_and_mapping_evidence() -> None:
    template = CertificateTemplate(
        stable_id="id",
        name="AnyPurpose",
        display_name="Any Purpose",
        distinguished_name="CN=AnyPurpose",
        schema_version=2,
        eku_oids=(ANY_PURPOSE_OID,),
        application_policy_oids=(),
        name_flags=0,
        enrollment_flags=NO_SECURITY_EXTENSION,
        authorized_signatures_required=0,
        security_descriptor=None,
        private_key_flags=0x10,
        minimum_key_size=2048,
        template_oid="1.3.6.1.4.1.311.21.8.1",
        issuance_policy_oids=("1.2.3.4",),
    )

    assert template.any_purpose_eku()
    assert template.client_authentication_enabled()
    assert not template.has_no_eku()
    assert template.no_security_extension()

    no_eku = replace(template, eku_oids=(), application_policy_oids=())
    assert no_eku.has_no_eku()


def test_certificate_application_policy_takes_precedence_over_legacy_eku() -> None:
    template = CertificateTemplate(
        stable_id="id",
        name="PolicyPrecedence",
        display_name="Policy Precedence",
        distinguished_name="CN=PolicyPrecedence",
        schema_version=2,
        eku_oids=(ANY_PURPOSE_OID, CLIENT_AUTH_OID, CERTIFICATE_REQUEST_AGENT_OID),
        application_policy_oids=("1.3.6.1.5.5.7.3.1",),
        name_flags=0,
        enrollment_flags=0,
        authorized_signatures_required=0,
        security_descriptor=None,
    )

    assert template.effective_application_policy_oids() == ("1.3.6.1.5.5.7.3.1",)
    assert not template.any_purpose_eku()
    assert not template.client_authentication_enabled()
    assert not template.certificate_request_agent_enabled()
