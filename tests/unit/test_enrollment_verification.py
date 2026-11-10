from dataclasses import replace

import pytest
from conftest import snapshot_factory
from test_ca_policy import ace, descriptor

from ce2t.analysis.checks.esc1 import ESC1Check
from ce2t.analysis.exploitability.evaluator import ExploitabilityEvaluator
from ce2t.models import TemplatePublication
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.models.constants import MICROSOFT_DEFAULT_POLICY_MODULE

PERMIT = CAServicePolicy(
    security=descriptor(ace()),
    policy_module=MICROSOFT_DEFAULT_POLICY_MODULE,
    request_disposition=1,
)


@pytest.mark.parametrize("esc_id", ["ESC1", "ESC2", "ESC13", "ESC15", "ESC17"])
@pytest.mark.parametrize(
    ("policy", "expected", "reason"),
    [
        (PERMIT, "exploitable", "allows automatic issuance"),
        (None, "unknown", "have not been verified"),
        (replace(PERMIT, security=descriptor()), "not_exploitable", "denies enrollment"),
        (replace(PERMIT, request_disposition=0x101), "not_exploitable", "manual approval"),
        (replace(PERMIT, security=None), "unknown", "could not be established"),
        (replace(PERMIT, security=b"invalid"), "unknown", "could not be established"),
        (replace(PERMIT, policy_module="Custom.Policy"), "unknown", "custom"),
        (replace(PERMIT, request_disposition=None), "unknown", "not confirmed"),
    ],
)
def test_template_enrollment_alone_does_not_establish_issuance(esc_id, policy, expected, reason):
    snapshot = snapshot_factory()
    finding = replace(ESC1Check().evaluate(snapshot)[0], esc_id=esc_id)
    snapshot = replace(
        snapshot,
        certificate_authorities=(
            replace(snapshot.certificate_authorities[0], service_policy=policy),
        ),
    )

    result = ExploitabilityEvaluator().evaluate(finding, snapshot)

    if esc_id == "ESC15" and expected == "exploitable":
        expected = "unknown"  # Patch state is a separate prerequisite.
    assert result.exploitability.value == expected
    assert reason in result.exploitability_reason


@pytest.mark.parametrize(
    ("alternative", "expected"),
    [
        (PERMIT, "exploitable"),
        (None, "unknown"),
        (replace(PERMIT, security=descriptor()), "not_exploitable"),
    ],
)
def test_denied_ca_does_not_hide_an_alternative_issuing_path(alternative, expected):
    snapshot = snapshot_factory()
    finding = ESC1Check().evaluate(snapshot)[0]
    first = replace(
        snapshot.certificate_authorities[0],
        service_policy=replace(PERMIT, security=descriptor()),
    )
    second = replace(first, stable_id="second-ca", name="SECOND", service_policy=alternative)
    snapshot = replace(
        snapshot,
        certificate_authorities=(first, second),
        publications=snapshot.publications
        + (TemplatePublication(second.stable_id, snapshot.certificate_templates[0].stable_id),),
    )

    result = ExploitabilityEvaluator().evaluate(finding, snapshot)

    assert result.exploitability.value == expected
    assert "TEST-CA" in result.exploitability_reason
    assert "SECOND" in result.exploitability_reason


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"complete": False}, "unknown"),
        ({"publications": ()}, "not_exploitable"),
        ({"certificate_authorities": ()}, "unknown"),
    ],
)
def test_missing_directory_or_publication_evidence(changes, expected):
    snapshot = snapshot_factory()
    finding = ESC1Check().evaluate(snapshot)[0]

    result = ExploitabilityEvaluator().evaluate(finding, replace(snapshot, **changes))

    assert result.exploitability.value == expected
