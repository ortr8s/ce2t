from dataclasses import replace

import pytest
from conftest import DOMAIN_SID, snapshot_factory
from test_ca_policy import ace, descriptor
from test_esc8 import _with_unresolved_template

from ce2t.analysis.checks.esc11 import ESC11Check
from ce2t.analysis.esc_analyzer import ESCAnalyzer
from ce2t.analysis.exploitability.evaluator import ExploitabilityEvaluator
from ce2t.models import ExploitabilityStatus
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import (
    AUTHENTICATED_USERS_SID,
    MICROSOFT_DEFAULT_POLICY_MODULE,
    PEND_ALL_REQUESTS,
)

DOMAIN_COMPUTERS = f"{DOMAIN_SID}-515"
DOMAIN_USERS = f"{DOMAIN_SID}-513"
DEFAULT_CA_SECURITY = descriptor(ace(AUTHENTICATED_USERS_SID))
# Windows Server default (0x641) without IF_ENFORCEENCRYPTICERTREQUEST.
UNENCRYPTED_FLAGS = 0x441


def _snapshot(
    interface_flags=UNENCRYPTED_FLAGS,
    enrollment_sid=DOMAIN_COMPUTERS,
    security=DEFAULT_CA_SECURITY,
    disposition=1,
    module=MICROSOFT_DEFAULT_POLICY_MODULE,
    **factory,
):
    snapshot = snapshot_factory(enrollment_sid=enrollment_sid, name_flags=0, **factory)
    policy = CAServicePolicy(
        security=security,
        policy_module=module,
        request_disposition=disposition,
        interface_flags=interface_flags,
        field_sources=(("interface_flags", "MS-CSRA"),),
    )
    authority = replace(snapshot.certificate_authorities[0], service_policy=policy)
    return replace(snapshot, certificate_authorities=(authority,), enrollment_endpoints=())


def test_unencrypted_rpc_enrollment_with_victim_template_is_exploitable() -> None:
    snapshot = _snapshot()

    raw = ESC11Check().evaluate(snapshot)
    finding = ESCAnalyzer().run_check("ESC11", snapshot)[0]

    assert raw[0].exploitability is ExploitabilityStatus.UNKNOWN
    assert finding.title == "ESC11: NTLM relay to RPC enrollment interface"
    assert (finding.severity, finding.confidence) == ("high", "high")
    assert finding.affected_object == "TEST-CA"
    assert finding.exploitability is ExploitabilityStatus.EXPLOITABLE
    assert "ESC1 (domain computers)" in finding.exploitability_reason
    assert "nothing was relayed" in finding.exploitability_reason
    assert finding.evidence[0].observed_value == "0x00000441; source=MS-CSRA"
    assert finding.evidence[-1].observed_value == "ESC1 (domain computers)"


@pytest.mark.parametrize("flags", [0x641, 0x200, 0x449, 0x8, None])
def test_enforced_disabled_or_unknown_interface_flags_produce_no_finding(flags) -> None:
    assert ESC11Check().evaluate(_snapshot(interface_flags=flags)) == []


def test_uncollected_ca_policy_produces_no_finding() -> None:
    snapshot = _snapshot()
    authority = replace(snapshot.certificate_authorities[0], service_policy=None)

    assert ESC11Check().evaluate(replace(snapshot, certificate_authorities=(authority,))) == []


def test_fingerprint_is_stable_across_scans_and_distinct_from_esc8() -> None:
    first = ESC11Check().evaluate(_snapshot())[0]
    second = ESC11Check().evaluate(replace(_snapshot(), scan_id="other-scan"))[0]

    assert first.fingerprint == second.fingerprint
    assert first.id != second.id


@pytest.mark.parametrize(
    "snapshot",
    [
        _snapshot(enrollment_sid=f"{DOMAIN_SID}-9999"),
        _snapshot(enrollment_flags=PEND_ALL_REQUESTS),
        _snapshot(signatures=1),
        _snapshot(eku_oids=("1.3.6.1.5.5.7.3.1",)),
        _snapshot(published=False),
        _snapshot(security=descriptor(ace(DOMAIN_COMPUTERS, allow=False))),
    ],
)
def test_unencrypted_rpc_without_victim_template_is_a_precondition(snapshot) -> None:
    finding = ESCAnalyzer().run_check("ESC11", snapshot)[0]

    assert finding.title.startswith("ESC11 (precondition)")
    assert finding.severity == "medium"
    assert finding.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert finding.evidence[-1].observed_value == "<none>"


@pytest.mark.parametrize(
    ("security", "expected"),
    [
        (descriptor(ace(DOMAIN_USERS)), ExploitabilityStatus.EXPLOITABLE),
        (None, ExploitabilityStatus.UNKNOWN),
        (descriptor(ace(DOMAIN_USERS, allow=False)), ExploitabilityStatus.NOT_EXPLOITABLE),
        (descriptor(ace(DOMAIN_COMPUTERS)), ExploitabilityStatus.NOT_EXPLOITABLE),
    ],
)
def test_user_relay_path_requires_matching_ca_permissions(security, expected) -> None:
    snapshot = _snapshot(enrollment_sid=DOMAIN_USERS, security=security)

    finding = ESCAnalyzer().run_check("ESC11", snapshot)[0]

    assert finding.exploitability is expected


def test_incomplete_evidence_is_unknown_not_safe() -> None:
    finding = ESCAnalyzer().run_check("ESC11", _snapshot(complete=False))[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "incomplete" in finding.exploitability_reason


@pytest.mark.parametrize("missing", [True, False])
def test_unresolved_template_acl_is_unconfirmed_and_unknown(missing) -> None:
    snapshot = _with_unresolved_template(_snapshot(enrollment_sid=DOMAIN_USERS), missing)

    finding = ESCAnalyzer().run_check("ESC11", snapshot)[0]

    assert finding.title.startswith("ESC11 (unconfirmed)")
    assert finding.confidence == "low"
    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert "ACL evidence is missing or incomplete for ESC1" in finding.exploitability_reason
    assert finding.evidence[-1].attribute_name == "nTSecurityDescriptor (relay victim templates)"


@pytest.mark.parametrize(
    ("options", "reason"),
    [
        ({"security": None}, "CA enrollment rights"),
        ({"security": descriptor(ace("S-1-5-32-555"))}, "CA enrollment rights"),
        ({"disposition": None}, "request disposition"),
        ({"module": "Custom.Policy"}, "unsupported"),
        ({"module": ""}, "issuance policy"),
    ],
)
def test_unresolved_ca_evidence_does_not_establish_exploitability(options, reason) -> None:
    finding = ESCAnalyzer().run_check("ESC11", _snapshot(**options))[0]

    assert finding.exploitability is ExploitabilityStatus.UNKNOWN
    assert reason in finding.exploitability_reason


@pytest.mark.parametrize("disposition", [0, 2, 3, 0x101])
@pytest.mark.parametrize("security", [None, DEFAULT_CA_SECURITY])
def test_ca_issuance_block_overrides_unknown_ca_rights(disposition, security) -> None:
    snapshot = _snapshot(disposition=disposition, security=security)

    finding = ESCAnalyzer().run_check("ESC11", snapshot)[0]

    # Pending approval is a confirmed block; any other disposition is merely unconfirmed.
    assert finding.exploitability is (
        ExploitabilityStatus.NOT_EXPLOITABLE
        if disposition == 0x101
        else ExploitabilityStatus.UNKNOWN
    )
    assert ("pending/manual approval" if disposition == 0x101 else "automatic issuance") in (
        finding.exploitability_reason
    )


def test_reassessment_after_flag_is_enforced_is_not_exploitable() -> None:
    finding = ESC11Check().evaluate(_snapshot())[0]

    reassessed = ExploitabilityEvaluator().evaluate(finding, _snapshot(interface_flags=0x641))

    assert reassessed.exploitability is ExploitabilityStatus.NOT_EXPLOITABLE
    assert "InterfaceFlags" in reassessed.exploitability_reason


def test_the_ca_and_each_relay_victim_template_are_referenced() -> None:
    from ce2t.models import ReferenceRole

    finding = ESCAnalyzer().run_check("ESC11", _snapshot())[0]

    assert finding.exploit_module == "exploit/esc11"
    assert [(item.role, item.name) for item in finding.related] == [
        (ReferenceRole.ISSUING_CA, "TEST-CA"),
        (ReferenceRole.TEMPLATE, "ESC1"),
    ]
