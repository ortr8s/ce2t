from ce2t.enumeration.normalization import ra_application_policy_oids
from ce2t.models.constants import CERTIFICATE_REQUEST_AGENT_OID, CT_FLAG_USE_LEGACY_PROVIDER


def test_ra_application_policy_legacy_multistring_is_preserved() -> None:
    errors: list[str] = []

    policies = ra_application_policy_oids([CERTIFICATE_REQUEST_AGENT_OID, "1.2.3.4"], 2, 0, errors)
    version_four_policies = ra_application_policy_oids(
        [CERTIFICATE_REQUEST_AGENT_OID], 4, CT_FLAG_USE_LEGACY_PROVIDER, errors
    )

    assert policies == (CERTIFICATE_REQUEST_AGENT_OID, "1.2.3.4")
    assert version_four_policies == (CERTIFICATE_REQUEST_AGENT_OID,)
    assert errors == []


def test_ra_application_policy_encoded_triplets_are_extracted() -> None:
    errors: list[str] = []
    encoded = (
        "msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`"
        "msPKI-RA-Application-Policies`PZPWSTR`"
        f"{CERTIFICATE_REQUEST_AGENT_OID}, 1.2.3.4`"
        "msPKI-Key-Usage`DWORD`2`"
    )

    version_three = ra_application_policy_oids(encoded, 3, 0, errors)
    version_four = ra_application_policy_oids(encoded, 4, 0, errors)

    assert version_three == (CERTIFICATE_REQUEST_AGENT_OID, "1.2.3.4")
    assert version_four == version_three
    assert errors == []


def test_malformed_encoded_ra_application_policy_is_reported() -> None:
    errors: list[str] = []

    policies = ra_application_policy_oids("msPKI-RA-Application-Policies`PZPWSTR", 3, 0, errors)

    assert policies == ()
    assert errors == ["Invalid encoded value for msPKI-RA-Application-Policies"]
