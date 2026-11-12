import socket
import time

import pytest
from test_relay_http import ISSUED_PAGE, PENDING_PAGE, FakeCertSrv
from test_relay_smb import Victim, authenticate

from ce2t.models.certificate import Disposition
from ce2t.transport.relay import ntlm_relay as relay_module
from ce2t.transport.relay.coerce import CoercionAttempt
from ce2t.transport.relay.ntlm_relay import CoercionRecord, NtlmRelay, RelayOutcome, relay, to_dict

VICTIM = "127.0.0.1"


@pytest.fixture
def material():
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "victim")])
    csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB-CA")]))
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return (
        csr.public_bytes(serialization.Encoding.DER),
        certificate.public_bytes(serialization.Encoding.DER),
    )


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def certsrv(material):
    servers = []

    def start(**options):
        options.setdefault("certificate", material[1])
        server = FakeCertSrv(**options)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def payload(server, csr, port, **changes):
    return {
        "url": server.url,
        "endpoint_address": "127.0.0.1",
        "template": "Machine",
        "csr": csr.hex(),
        "san": "",
        "victim": VICTIM,
        "listener": VICTIM,
        "bind_address": "127.0.0.1",
        "port": port,
        "mode": "auto",
        "methods": ["petitpotam"],
        "timeout": 5,
        "domain": "lab.com",
        "username": "bwayne",
        "secret": "private-test-secret",
        "method": "password",
        **changes,
    }


@pytest.fixture
def coercion(monkeypatch):
    """Replace coercion with a stand-in; optionally let it authenticate for real."""
    state = {
        "port": 0,
        "authenticate": True,
        "calls": [],
        "original": relay_module.coerce,
    }

    def fake_coerce(
        victim_payload, address, *, methods=(), stop=lambda: False, announce=lambda _: None
    ):
        state["calls"].append((victim_payload, address, methods))
        announce("Coercing with petitpotam")
        if state["authenticate"]:
            # The listener must already accept connections, or this fails outright.
            victim = Victim(state["port"])
            try:
                victim.negotiate()
                authenticate(victim)
            finally:
                victim.close()
        return (CoercionAttempt("petitpotam", True, "call returned the expected error"),)

    monkeypatch.setattr(relay_module, "coerce", fake_coerce)
    return state


def test_a_coerced_authentication_yields_a_certificate(certsrv, coercion, material):
    csr, certificate = material
    server = certsrv()
    port = free_port()
    coercion["port"] = port

    outcome = relay(payload(server, csr, port))

    assert outcome.errors == ()
    assert outcome.identity == "LAB\\DC02$"
    assert outcome.listener == f"{VICTIM}:{port}"
    assert outcome.enrollment is not None
    assert outcome.enrollment.disposition is Disposition.ISSUED
    assert outcome.enrollment.request_id == 14
    assert outcome.enrollment.certificate == certificate
    assert outcome.coercion == (
        CoercionRecord("petitpotam", True, "call returned the expected error"),
    )
    # The request was submitted as the relayed victim, on the relayed connection.
    assert server.forms[0]["CertAttrib"] == ["CertificateTemplate:Machine"]


def test_the_coercion_is_told_the_victim_and_the_listener(certsrv, coercion, material):
    csr, _ = material
    server = certsrv()
    port = free_port()
    coercion["port"] = port

    relay(payload(server, csr, port))

    victim_payload, address, methods = coercion["calls"][0]
    assert address == VICTIM
    assert victim_payload["address"] == VICTIM
    assert victim_payload["username"] == "bwayne"
    assert methods == ("petitpotam",)


def test_a_pending_request_is_reported_without_a_certificate(certsrv, coercion, material):
    csr, _ = material
    server = certsrv(page=PENDING_PAGE)
    port = free_port()
    coercion["port"] = port

    outcome = relay(payload(server, csr, port))

    assert outcome.enrollment is not None
    assert outcome.enrollment.disposition is Disposition.PENDING
    assert outcome.enrollment.certificate is None
    assert outcome.identity == "LAB\\DC02$"


def test_coercion_that_brings_no_victim_still_reports_its_attempts(certsrv, coercion, material):
    csr, _ = material
    server = certsrv()
    coercion["authenticate"] = False

    outcome = relay(payload(server, csr, free_port(), timeout=0.3))

    assert outcome.enrollment is None
    # The diagnostic that matters: the calls were dispatched, nothing arrived.
    assert outcome.coercion[0].dispatched is True
    assert any("within" in error for error in outcome.errors)


def test_coercion_attempts_survive_a_relay_that_fails_at_once(certsrv, coercion, material):
    """A victim that connects but cannot be relayed must not hide that coercion worked."""
    csr, _ = material
    server = certsrv()
    port = free_port()
    coercion["port"] = port
    coercion["authenticate"] = False

    def connect_and_fail(
        victim_payload, address, *, methods=(), stop=lambda: False, announce=lambda _: None
    ):
        coercion["calls"].append((victim_payload, address, methods))
        # Speaks SMB1 with no SMB2 dialect, so serve_once fails while this thread runs.
        victim = Victim(port)
        try:
            victim.send_raw(b"\xffSMB" + bytes([0x72]) + b"\0" * 27 + b"\x00\x00\x00")
        finally:
            victim.close()
        return (CoercionAttempt("petitpotam", True, "call returned the expected error"),)

    relay_module.coerce = connect_and_fail
    try:
        outcome = relay(payload(server, csr, port, timeout=5))
    finally:
        relay_module.coerce = coercion["original"]

    assert outcome.enrollment is None
    assert outcome.errors
    # The attempt is reported even though the relay raised before the thread returned.
    assert outcome.coercion == (
        CoercionRecord("petitpotam", True, "call returned the expected error"),
    )


def test_coercion_goes_quiet_once_the_victim_arrived(certsrv, coercion, material, monkeypatch):
    """The victim answers before its call returns, so that reply lands mid-enrollment."""
    csr, _ = material
    server = certsrv()
    port = free_port()
    coercion["port"] = port
    authenticating = relay_module.coerce

    def reply_late(
        victim_payload, address, *, methods=(), stop=lambda: False, announce=lambda _: None
    ):
        attempts = authenticating(
            victim_payload, address, methods=methods, stop=stop, announce=announce
        )
        while not stop():
            time.sleep(0.01)
        announce("petitpotam: dispatched (call returned the expected error)")
        return attempts

    monkeypatch.setattr(relay_module, "coerce", reply_late)
    reported: list[str] = []

    outcome = relay(payload(server, csr, port), report=reported.append)

    assert reported[-4:] == [
        "Coercing with petitpotam",
        "Relayed the authentication of LAB\\DC02$",
        "Requesting Machine",
        "The CA answered issued",
    ]
    # The late reply is dropped from the live report only; the outcome still carries it.
    assert outcome.coercion == (
        CoercionRecord("petitpotam", True, "call returned the expected error"),
    )


def test_listen_mode_triggers_nothing(certsrv, coercion, material):
    csr, _ = material
    server = certsrv()

    outcome = relay(payload(server, csr, free_port(), mode="listen", timeout=0.3))

    assert coercion["calls"] == []
    assert outcome.coercion == ()
    assert outcome.errors


def test_an_endpoint_without_ntlm_is_refused_before_coercing(certsrv, coercion, material):
    csr, _ = material
    server = certsrv(offered=("Basic",))
    coercion["port"] = free_port()

    outcome = relay(payload(server, csr, coercion["port"]))

    # No victim is spent on an endpoint that cannot be relayed to.
    assert coercion["calls"] == []
    assert outcome.enrollment is None
    assert any("does not offer NTLM" in error for error in outcome.errors)


def test_a_ces_endpoint_is_refused_before_coercing(certsrv, coercion, material):
    csr, _ = material
    server = certsrv()
    outcome = relay(
        payload(
            server,
            csr,
            free_port(),
            url="https://ca01.lab.com/LAB-CA_CES_Kerberos/service.svc/CES",
        )
    )

    assert coercion["calls"] == []
    assert any("WSTEP" in error for error in outcome.errors)


def test_the_outcome_survives_the_worker_boundary(certsrv, coercion, material):
    csr, certificate = material
    server = certsrv()
    port = free_port()
    coercion["port"] = port

    outcome = relay(payload(server, csr, port))
    restored = relay_module._outcome(to_dict(outcome))

    assert restored == outcome
    assert restored.enrollment is not None
    assert restored.enrollment.certificate == certificate


def test_the_worker_reports_each_stage_while_it_runs(certsrv, material):
    """The real subprocess: progress must arrive during the wait, not after it."""
    csr, _ = material
    server = certsrv()
    port = free_port()
    reported: list[str] = []

    outcome = NtlmRelay().run(
        url=server.url,
        endpoint_address="127.0.0.1",
        template="Machine",
        csr=csr,
        victim="127.0.0.1",
        listener="127.0.0.1",
        bind_address="127.0.0.1",
        port=port,
        mode="listen",
        timeout=1,
        progress=reported.append,
    )

    assert any("for NTLM" in line for line in reported)
    assert any("offers NTLM" in line for line in reported)
    assert f"Listening on 127.0.0.1:{port}" in reported
    assert any("Waiting up to 1s" in line for line in reported)
    # The endpoint was checked before the listener was bound, and both before the wait.
    assert reported.index(f"Listening on 127.0.0.1:{port}") < len(reported) - 1
    # No victim arrived, so the run reports that rather than an enrollment.
    assert outcome.enrollment is None
    assert any("within" in error for error in outcome.errors)


def test_a_worker_line_that_is_not_an_event_is_ignored():
    assert relay_module._event("") is None
    assert relay_module._event("impacket noise\n") is None
    assert relay_module._event("[1, 2]") is None
    assert relay_module._event('{"progress": "bound"}') == {"progress": "bound"}


def test_a_malformed_worker_response_is_rejected():
    with pytest.raises(ValueError, match="relay outcome"):
        relay_module._outcome(["not", "an", "object"])


def test_an_empty_outcome_round_trips():
    outcome = RelayOutcome(errors=("nothing happened",))

    assert relay_module._outcome(to_dict(outcome)) == outcome


def test_the_relay_releases_its_port(certsrv, coercion, material):
    csr, _ = material
    server = certsrv()
    port = free_port()
    coercion["port"] = port

    relay(payload(server, csr, port))

    # A second run on the same port proves the listener was closed.
    outcome = relay(payload(server, csr, port))
    assert outcome.enrollment is not None
    assert ISSUED_PAGE  # the fake site issues on every submission


@pytest.fixture
def icpr_ca(material, monkeypatch):
    """A CA whose ICPR endpoint the endpoint mapper lookup resolves to."""
    from test_relay_rpc import FakeIcpr

    from ce2t.transport.relay import icpr_enrollment

    server = FakeIcpr(certificate=material[1])
    monkeypatch.setattr(icpr_enrollment, "ENDPOINT_MAPPER_PORT", server.port)
    monkeypatch.setattr(icpr_enrollment.epm, "hept_map", lambda *args, **kwargs: server.binding)
    yield server
    server.close()


def rpc_payload(csr, port, **changes):
    return {
        "protocol": "rpc",
        "ca_host": "ca01.lab.com",
        "ca_name": "LAB-CA",
        "endpoint_address": "127.0.0.1",
        "template": "Machine",
        "csr": csr.hex(),
        "victim": VICTIM,
        "listener": VICTIM,
        "bind_address": "127.0.0.1",
        "port": port,
        "mode": "auto",
        "methods": ["petitpotam"],
        "timeout": 5,
        "domain": "lab.com",
        "username": "bwayne",
        "secret": "private-test-secret",
        "method": "password",
        **changes,
    }


def test_a_coerced_authentication_yields_a_certificate_over_rpc(icpr_ca, coercion, material):
    csr, certificate = material
    port = free_port()
    coercion["port"] = port
    stages = []

    outcome = relay(rpc_payload(csr, port), report=stages.append)

    assert outcome.errors == ()
    assert outcome.identity == "LAB\\DC02$"
    assert outcome.enrollment is not None
    assert outcome.enrollment.disposition is Disposition.ISSUED
    assert outcome.enrollment.certificate == certificate
    # The request was submitted as the relayed victim, on the relayed connection.
    assert icpr_ca.requests == [("LAB-CA", "CertificateTemplate:Machine", csr)]
    assert len(icpr_ca.authentications) == 1
    assert stages[:2] == [
        "Resolving the ICPR endpoint of ca01.lab.com",
        f"ICPR answers on {icpr_ca.binding}",
    ]


def test_an_unreachable_icpr_endpoint_stops_the_relay_before_coercion(
    coercion, material, monkeypatch
):
    from ce2t.transport.relay import icpr_enrollment

    csr, _ = material
    monkeypatch.setattr(icpr_enrollment, "ENDPOINT_MAPPER_PORT", free_port())

    outcome = relay(rpc_payload(csr, free_port()))

    assert outcome.enrollment is None
    assert any("endpoint mapper" in error for error in outcome.errors)
    # No victim is triggered for a target that cannot be relayed to.
    assert coercion["calls"] == []


def test_the_worker_is_told_to_relay_over_rpc(material):
    """The real subprocess: the RPC target must survive the worker boundary."""
    csr, _ = material
    reported: list[str] = []

    outcome = NtlmRelay().run(
        protocol="rpc",
        ca_host="ca01.lab.com",
        ca_name="LAB-CA",
        # Nothing here serves ICPR, so the run ends at the endpoint check.
        endpoint_address="127.0.0.1",
        template="Machine",
        csr=csr,
        victim="127.0.0.1",
        listener="127.0.0.1",
        bind_address="127.0.0.1",
        port=free_port(),
        mode="listen",
        timeout=1,
        progress=reported.append,
    )

    assert reported == ["Resolving the ICPR endpoint of ca01.lab.com"]
    assert outcome.enrollment is None
    assert any("ca01.lab.com" in error for error in outcome.errors)
