from ce2t.models import CertificateTemplate
from ce2t.models.constants import CLIENT_AUTH_OID, CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT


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
