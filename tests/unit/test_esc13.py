from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, snapshot_factory

from ce2t.analysis.checks.esc13 import ESC13Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.models import (
    ExploitabilityStatus,
    PKIObject,
    Principal,
    PrincipalType,
    ReferenceRole,
)
from ce2t.models.constants import PEND_ALL_REQUESTS

POLICY_OID = "1.3.6.1.4.1.311.21.8.1.2.3.4.5.6.7.8"
GROUP_SID = f"{DOMAIN_SID}-1201"
GROUP_DN = "CN=ESC13 Group,CN=Users,DC=example,DC=test"
POLICY_DN = (
    "CN=1.ABCDEF,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=example,DC=test"
)


def _snapshot(
    *,
    issuance_policy_oids=(POLICY_OID,),
    group_link_dn=GROUP_DN,
    group_privileged=False,
    resolve_group=True,
    **factory,
):
    snapshot = snapshot_factory(name_flags=0, **factory)
    template = replace(
        snapshot.certificate_templates[0], issuance_policy_oids=issuance_policy_oids
    )
    policy = PKIObject(
        stable_id="policy-guid",
        name="1.ABCDEF",
        distinguished_name=POLICY_DN,
        object_class="msPKI-Enterprise-Oid",
        security_descriptor=None,
        oid=POLICY_OID,
        group_link_dn=group_link_dn,
    )
    group = Principal(
        sid=GROUP_SID,
        name="ESC13 Group",
        distinguished_name=GROUP_DN,
        principal_type=PrincipalType.GROUP,
        token_sids=frozenset({GROUP_SID}),
        privileged=group_privileged,
    )
    return replace(
        snapshot,
        certificate_templates=(template,),
        pki_objects=(policy,),
        principals=snapshot.principals + ((group,) if resolve_group else ()),
    )


@pytest.mark.parametrize("eku_oids", [("1.3.6.1.5.5.7.3.2",), ()])
def test_linked_issuance_policy_on_enrollable_template_is_reported(eku_oids) -> None:
    findings = ESCAnalyzer().run_check("ESC13", _snapshot(eku_oids=eku_oids))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    assert finding.affected_object == "ESC1"
    assert finding.evidence[0].attribute_name == "msPKI-Certificate-Policy"
    assert finding.evidence[1].source_dn == POLICY_DN
    assert finding.evidence[1].observed_value == f"{POLICY_OID} -> ESC13 Group"
    assert "ESC13 Group" in finding.description


def test_privileged_linked_group_raises_severity() -> None:
    finding = ESC13Check().evaluate(_snapshot(group_privileged=True))[0]

    assert finding.severity == "critical"


def test_unresolved_linked_group_is_reported_by_dn() -> None:
    finding = ESC13Check().evaluate(_snapshot(resolve_group=False))[0]

    assert finding.severity == "high"
    assert finding.evidence[1].observed_value == f"{POLICY_OID} -> {GROUP_DN}"


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(issuance_policy_oids=()),
        _snapshot(issuance_policy_oids=("1.2.3.4",)),
        _snapshot(group_link_dn=""),
        _snapshot(published=False),
        _snapshot(descriptor=False),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(eku_oids=("1.3.6.1.5.5.7.3.1",)),
        _snapshot(enrollment_sid=f"{DOMAIN_SID}-512"),
    ],
)
def test_no_finding_without_low_privileged_linked_policy_path(snapshot) -> None:
    assert ESC13Check().evaluate(snapshot) == []


@pytest.mark.parametrize(
    ("enrollment_sid", "expected"),
    [
        (f"{DOMAIN_SID}-513", ExploitabilityStatus.UNKNOWN),
        ("S-1-5-32-545", ExploitabilityStatus.NOT_EXPLOITABLE),
    ],
)
def test_exploitability_follows_current_actor_enrollment(enrollment_sid, expected) -> None:
    finding = ESCAnalyzer().run_check("ESC13", _snapshot(enrollment_sid=enrollment_sid))[0]

    assert finding.exploitability is expected


def test_fingerprint_is_stable_across_scan_revisions() -> None:
    first = ESC13Check().evaluate(_snapshot())[0]
    second = ESC13Check().evaluate(_snapshot(scan_id="scan-0002"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


def test_finding_references_its_template_and_publishing_ca() -> None:
    finding = ESC13Check().evaluate(_snapshot())[0]

    assert [(item.role, item.name) for item in finding.related] == [
        (ReferenceRole.TEMPLATE, "ESC1"),
        (ReferenceRole.ISSUING_CA, "TEST-CA"),
    ]
