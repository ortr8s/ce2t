from __future__ import annotations

from dataclasses import replace

from conftest import DOMAIN_SID, DOMAIN_USERS_SID, USER_SID, snapshot_factory

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.checks.evidence_labels import (
    owner_label,
    policy_labels,
    principal_labels,
)
from ce2t.models.constants import CLIENT_AUTH_OID


def test_policy_labels_name_known_oids_and_keep_unknown_ones() -> None:
    assert policy_labels((CLIENT_AUTH_OID, "1.2.3.4")) == (
        f"Client Authentication ({CLIENT_AUTH_OID}),\n1.2.3.4"
    )


def test_principal_labels_name_each_principal_and_fall_back_to_sid() -> None:
    operator = snapshot_factory().current_principal
    unnamed = replace(operator, sid=f"{DOMAIN_SID}-4242", name="")

    assert principal_labels((operator, unnamed)) == (
        f"operator@example.test ({USER_SID}),\n{DOMAIN_SID}-4242"
    )


def test_owner_label_uses_snapshot_principals() -> None:
    snapshot = snapshot_factory()

    assert owner_label(snapshot, USER_SID.lower()) == f"operator@example.test ({USER_SID})"
    assert owner_label(snapshot, f"{DOMAIN_SID}-512") == f"{DOMAIN_SID}-512"


def test_esc1_evidence_names_policies_and_enrollers() -> None:
    finding = ESC1Check().evaluate(snapshot_factory())[0]
    observed = {item.attribute_name: item.observed_value for item in finding.evidence}

    assert observed["pKIExtendedKeyUsage / msPKI-Certificate-Application-Policy"] == (
        f"Client Authentication ({CLIENT_AUTH_OID})"
    )
    assert f"Domain Users ({DOMAIN_USERS_SID})" in observed["nTSecurityDescriptor"]
