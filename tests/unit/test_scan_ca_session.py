from dataclasses import replace
from datetime import timedelta
from io import StringIO

import pytest
from rich.console import Console
from test_esc3_verification import verified_snapshot
from test_session_manager import FakeDirectory

from ce2t.application.scan.all import ScanService
from ce2t.config.settings import Settings
from ce2t.enumeration.ca_assessment import CAAssessmentCollector
from ce2t.exceptions import ConfigurationError
from ce2t.models.ca_policy import CAServicePolicy
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.ca.policy import CAPolicyReader


@pytest.mark.parametrize("selected_target", ["", "target@example.test"])
def test_one_login_reuses_credentials_and_preserves_actor(monkeypatch, tmp_path, selected_target):
    snapshot = verified_snapshot()
    if not selected_target:
        snapshot = replace(snapshot, esc3_target=None)
    snapshot = replace(
        snapshot,
        current_principal=replace(snapshot.current_principal, name="operator@example.test"),
    )
    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    monkeypatch.setattr(
        "ce2t.application.scan.all.DataCollector.collect_all", lambda _: snapshot
    )
    targets = []

    def resolve(self, collected, directory, target):
        targets.append(target)
        return collected

    monkeypatch.setattr(CAAssessmentCollector, "_resolve_target", resolve)
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_ca_trustees", lambda self, s, d: s)
    monkeypatch.setattr(CAAssessmentCollector, "_probe_endpoints", lambda self, s, *args: s)
    reads = []

    def collect(self, ca, domain, credentials, **kwargs):
        assert credentials.secret == "temporary-secret"
        reads.append((credentials, credentials.username, kwargs["address"]))
        return replace(ca.service_policy, reader_identity=credentials.username)

    monkeypatch.setattr(CAPolicyReader, "collect", collect)
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    output = StringIO()
    prompts = []

    def secret_reader(prompt):
        prompts.append(prompt)
        return "temporary-secret"

    shell = InteractiveShell(
        context, ConsoleRenderer(Console(file=output, width=180)), secret_reader=secret_reader
    )
    context.connection_values.update(
        DC_IP="192.0.2.10",
        DC_HOST_NAME="dc.example.test",
        DOMAIN="example.test",
        USERNAME="operator@example.test",
        ESC3_TARGET=selected_target,
    )
    try:
        shell.dispatch("connect")
        shell.dispatch("use scan/all")
        shell.dispatch("run")
        shell.dispatch("run")
        assert len(prompts) == 1
        assert targets == (["target@example.test"] * 2 if selected_target else [])
        assert len(reads) == 2
        assert all(c.secret == "" for c, _, _ in reads)
        assert all(name == "operator@example.test" for _, name, _ in reads)
        assert all(address == "" for _, _, address in reads)
        loaded = context.workspace.latest_snapshot()
        assert loaded.current_principal == snapshot.current_principal
        assert loaded.esc3_target == snapshot.esc3_target
        assert loaded.certificate_authorities[0].service_policy.reader_identity == (
            "operator@example.test"
        )
        esc3 = [f for f in context.latest_findings if f.esc_id == "ESC3"]
        assert esc3[0].exploitability.value == "exploitable"
        assert "temporary-secret" not in output.getvalue()
        copy = context.session_manager.credentials_copy()
        try:
            assert "temporary-secret" not in repr(context.module_run_context(copy))
        finally:
            copy.clear()
        assert context.session_manager._credentials.secret == "temporary-secret"
        previous_credentials = context.session_manager._credentials
        shell.dispatch("set USERNAME second@example.test")
        shell.dispatch("run")
        assert len(reads) == 2
        assert len(prompts) == 1
        assert "identity changed; reconnect" in output.getvalue()

        snapshot = replace(
            snapshot,
            scan_id="second-account-scan",
            captured_at=snapshot.captured_at + timedelta(seconds=1),
            current_principal=replace(snapshot.current_principal, name="second@example.test"),
        )
        shell.dispatch("connect")
        shell.dispatch("run")
        assert previous_credentials.secret == ""
        assert len(prompts) == 2
        assert len(reads) == 3
        assert reads[-1][1] == "second@example.test"
        assert reads[-1][0].secret == ""
        loaded = context.workspace.latest_snapshot()
        assert loaded.current_principal.name == "second@example.test"
        assert loaded.certificate_authorities[0].service_policy.reader_identity == (
            "second@example.test"
        )
    finally:
        context.close()
    assert not any(b"temporary-secret" in p.read_bytes() for p in tmp_path.rglob("*.sqlite*"))


@pytest.mark.parametrize("with_target", [False, True])
@pytest.mark.parametrize("readable", [False, True])
def test_scan_collects_policy_and_preserves_unknowns(monkeypatch, tmp_path, with_target, readable):
    snapshot = verified_snapshot()
    if not with_target:
        snapshot = replace(snapshot, esc3_target=None)
    monkeypatch.setattr(
        "ce2t.application.scan.all.DataCollector.collect_all", lambda _: snapshot
    )
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_target", lambda self, s, d, u: s)
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_ca_trustees", lambda self, s, d: s)
    monkeypatch.setattr(CAAssessmentCollector, "_probe_endpoints", lambda self, s, *args: s)
    calls = []

    class Reader:
        def collect(self, ca, domain, credentials, **kwargs):
            calls.append(kwargs["address"])
            return (
                ca.service_policy
                if readable
                else CAServicePolicy(errors=("CA policy access denied",))
            )

    context = RuntimeContext(Settings(workspace_root=tmp_path))
    credentials = CredentialMaterial(snapshot.current_principal.name, "ephemeral-password")
    try:
        result = ScanService(reader=Reader()).run(
            None,
            "example.test",
            snapshot.current_principal.name,
            context.workspace,
            "scan/all",
            credentials=credentials,
            target_user="target" if with_target else "",
            ca_server=snapshot.certificate_authorities[0].dns_host_name,
            ca_address="192.0.2.50",
        )
        assert calls == ["192.0.2.50"]
        assert credentials.secret == ""
        assert result.findings[0].exploitability.value == ("exploitable" if readable else "unknown")
        if not with_target:
            assert "set ESC3_TARGET" not in result.findings[0].exploitability_reason
        loaded = context.workspace.latest_snapshot()
        assert loaded.certificate_authorities[0].service_policy.errors == (
            () if readable else ("CA policy access denied",)
        )
    finally:
        context.close()


def test_scan_clears_credential_copy_on_collection_failure(monkeypatch):
    def fail(self):
        raise RuntimeError("LDAP unavailable")

    monkeypatch.setattr("ce2t.application.scan.all.DataCollector.collect_all", fail)
    credentials = CredentialMaterial("actor", "ephemeral-password")
    with pytest.raises(RuntimeError, match="LDAP unavailable"):
        ScanService().run(None, "example.test", "actor", None, "scan/all", credentials=credentials)
    assert credentials.secret == ""


def test_scan_rejects_separate_ca_credentials_before_collection(monkeypatch):
    def unexpected_collection(self):
        pytest.fail("Mixed-account scan must fail before any collection")

    monkeypatch.setattr(
        "ce2t.application.scan.all.DataCollector.collect_all", unexpected_collection
    )
    credentials = CredentialMaterial("separate-reader", "ephemeral-password")
    with pytest.raises(ConfigurationError, match="must match the connected assessment account"):
        ScanService().run(None, "example.test", "actor", None, "scan/all", credentials=credentials)
    assert credentials.secret == ""


def _two_ca_snapshot():
    snapshot = verified_snapshot()
    first = snapshot.certificate_authorities[0]
    second = replace(
        first,
        stable_id="ca-2",
        name="SECOND-CA",
        dns_host_name="ca02.example.test",
        distinguished_name=first.distinguished_name.replace(first.name, "SECOND-CA"),
    )
    return replace(snapshot, certificate_authorities=(first, second))


def test_ca_overrides_pair_hosts_and_addresses_by_position(monkeypatch):
    snapshot = _two_ca_snapshot()
    first, second = snapshot.certificate_authorities
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_ca_trustees", lambda self, s, d: s)
    probed = []

    def probe(self, collected, domain, credentials, addresses, progress):
        probed.append(addresses)
        return collected

    monkeypatch.setattr(CAAssessmentCollector, "_probe_endpoints", probe)
    reads = {}

    class Reader:
        def collect(self, ca, domain, credentials, **kwargs):
            reads[ca.name] = kwargs["address"]
            return CAServicePolicy()

    CAAssessmentCollector(reader=Reader()).enrich(
        snapshot,
        None,
        "example.test",
        CredentialMaterial("operator", "secret"),
        ca_server=f"{second.dns_host_name.upper()}, {first.dns_host_name}",
        ca_address="192.0.2.60, 192.0.2.50",
    )

    assert reads == {first.name: "192.0.2.50", second.name: "192.0.2.60"}
    assert probed == [
        {first.dns_host_name: "192.0.2.50", second.dns_host_name: "192.0.2.60"}
    ]


def test_ca_host_name_without_ca_ip_overrides_no_address(monkeypatch):
    snapshot = verified_snapshot()
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_ca_trustees", lambda self, s, d: s)
    monkeypatch.setattr(CAAssessmentCollector, "_probe_endpoints", lambda self, s, *args: s)
    reads = []

    class Reader:
        def collect(self, ca, domain, credentials, **kwargs):
            reads.append(kwargs["address"])
            return CAServicePolicy()

    CAAssessmentCollector(reader=Reader()).enrich(
        snapshot,
        None,
        "example.test",
        CredentialMaterial("operator", "secret"),
        ca_server=snapshot.certificate_authorities[0].dns_host_name,
        ca_address="",
    )

    assert reads == [""]


@pytest.mark.parametrize(
    ("ca_server", "ca_address", "message"),
    [
        ("ca02.example.test,ca02.example.test", "192.0.2.60", "same number of entries"),
        ("ca02.example.test,ca09.example.test", "192.0.2.60,192.0.2.69", "ca09.example.test"),
    ],
)
def test_ca_overrides_reject_mismatched_or_unknown_hosts(ca_server, ca_address, message):
    with pytest.raises(ConfigurationError, match=message):
        CAAssessmentCollector(reader=None).enrich(
            _two_ca_snapshot(),
            None,
            "example.test",
            CredentialMaterial("operator", "secret"),
            ca_server=ca_server,
            ca_address=ca_address,
        )


@pytest.mark.parametrize(
    ("previous_domain", "answer", "asked", "scanned"),
    [
        ("other.test", "n", True, False),
        ("other.test", "", True, False),
        ("other.test", "yes", True, True),
        ("EXAMPLE.TEST.", "", False, True),
    ],
)
def test_run_asks_before_mixing_domains_in_one_workspace(
    monkeypatch, tmp_path, previous_domain, answer, asked, scanned
):
    snapshot = verified_snapshot()
    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    collections = []

    def collect_all(_):
        collections.append(True)
        return snapshot

    monkeypatch.setattr("ce2t.application.scan.all.DataCollector.collect_all", collect_all)
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_target", lambda self, s, d, u: s)
    monkeypatch.setattr(CAAssessmentCollector, "_resolve_ca_trustees", lambda self, s, d: s)
    monkeypatch.setattr(CAAssessmentCollector, "_probe_endpoints", lambda self, s, *args: s)
    monkeypatch.setattr(CAPolicyReader, "collect", lambda self, ca, *a, **k: ca.service_policy)
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    context.workspace.save_assessment(
        replace(
            snapshot,
            scan_id="earlier-scan",
            domain=replace(snapshot.domain, dns_name=previous_domain),
        ),
        [],
        "scan/all",
    )
    questions = []

    def confirm_reader(prompt):
        questions.append(prompt)
        return answer

    output = StringIO()
    shell = InteractiveShell(
        context,
        ConsoleRenderer(Console(file=output, width=180)),
        secret_reader=lambda _: "temporary-secret",
        confirm_reader=confirm_reader,
    )
    context.connection_values.update(
        DC_IP="192.0.2.10",
        DC_HOST_NAME="dc.example.test",
        DOMAIN="example.test",
        USERNAME=snapshot.current_principal.name,
    )
    try:
        shell.dispatch("connect")
        shell.dispatch("use scan/all")
        shell.dispatch("run")
        assert bool(questions) is asked
        assert bool(collections) is scanned
        assert ("Run cancelled" in output.getvalue()) is not scanned
        expected = snapshot.domain.dns_name if scanned else previous_domain
        assert context.workspace.last_scan_domain() == expected
    finally:
        context.close()


def _connected_ca_host(context: RuntimeContext) -> str:
    copy = context.session_manager.credentials_copy()
    try:
        return context.module_run_context(copy).ca_server
    finally:
        copy.clear()


@pytest.mark.parametrize(
    ("published", "option", "answer", "asked", "expected"),
    [
        (0, "", "", False, ""),
        (1, "", "", False, "ca01.example.test"),
        (2, "", "2", True, "ca02.example.test"),
        (2, "", "3", True, ""),
        (2, "", "", True, ""),
        (2, "ca02.example.test", "", False, "ca02.example.test"),
    ],
)
def test_connect_chooses_one_ca_for_the_connection(
    monkeypatch, tmp_path, published, option, answer, asked, expected
):
    authorities = _two_ca_snapshot().certificate_authorities[:published]
    monkeypatch.setattr("ce2t.application.session_manager.Ldap3DirectoryTransport", FakeDirectory)
    monkeypatch.setattr(
        "ce2t.shell.commands.published_authorities", lambda directory, domain: authorities
    )
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    questions = []

    def choice_reader(prompt):
        questions.append(prompt)
        return answer

    output = StringIO()
    shell = InteractiveShell(
        context,
        ConsoleRenderer(Console(file=output, width=180)),
        secret_reader=lambda _: "temporary-secret",
        confirm_reader=choice_reader,
    )
    context.connection_values.update(
        DC_IP="192.0.2.10",
        DC_HOST_NAME="dc.example.test",
        DOMAIN="example.test",
        USERNAME="operator@example.test",
        CA_HOST_NAME=option,
    )
    try:
        shell.dispatch("connect")
        assert bool(questions) is asked
        assert _connected_ca_host(context) == expected
        assert ("No CA chosen" in output.getvalue()) is (asked and not expected)
        if asked:
            assert "[2] SECOND-CA (ca02.example.test)" in output.getvalue()

        # The choice belongs to the connection: the next connect makes its own.
        authorities = authorities[:1]
        shell.dispatch("connect")
        assert _connected_ca_host(context) == (
            option or (authorities[0].dns_host_name if authorities else "")
        )
    finally:
        context.close()
