"""The SMB2 side of the ESC8 relay, driven by a scripted victim over a real socket.

A coerced host performs an authentication and nothing else, so the client here sends
NEGOTIATE and the two SESSION_SETUP rounds with genuine impacket NTLM messages. What
the tests pin down is that the relay is a byte-for-byte pass-through in both
directions: re-encoding any of the three messages would invalidate the client's
message integrity code against a real target.
"""

import socket
import struct
import threading

import pytest
from impacket import nt_errors, ntlm
from impacket import smb3structs as smb2
from impacket.spnego import SPNEGO_NegTokenInit, SPNEGO_NegTokenResp, TypesMech
from test_http_endpoint import challenge_message

from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.transport.relay.smb_listener import (
    MAX_HANDSHAKE_RESTARTS,
    RelayedIdentity,
    SmbRelayListener,
)

MECH = TypesMech["NTLMSSP - Microsoft NTLM Security Support Provider"]
VICTIM_DOMAIN = "LAB"
VICTIM_USER = "DC02$"


class FakeTarget:
    """Stands in for the CA enrollment connection the authentication is forwarded to."""

    def __init__(self, *, challenge=None, complete_error=None, challenge_error=None):
        self._challenge = challenge if challenge is not None else challenge_message()
        self._complete_error = complete_error
        self._challenge_error = challenge_error
        self.negotiate_messages: list[bytes] = []
        self.authenticate_messages: list[bytes] = []

    def challenge(self, negotiate_message: bytes) -> bytes:
        self.negotiate_messages.append(negotiate_message)
        if self._challenge_error is not None:
            raise self._challenge_error
        return self._challenge

    def complete(self, authenticate_message: bytes) -> None:
        self.authenticate_messages.append(authenticate_message)
        if self._complete_error is not None:
            raise self._complete_error


class Victim:
    """An SMB2 client that only authenticates, as a coerced machine account does."""

    def __init__(self, port: int) -> None:
        self._socket = socket.create_connection(("127.0.0.1", port), timeout=5)
        self._message_id = 0

    def send(self, command: int, body) -> None:
        packet = smb2.SMB2Packet()
        packet["Command"] = command
        packet["MessageID"] = self._message_id
        packet["CreditRequestResponse"] = 1
        packet["Data"] = body
        self._message_id += 1
        data = packet.getData()
        self._socket.sendall(struct.pack(">I", len(data)) + data)

    def send_raw(self, data: bytes) -> None:
        self._socket.sendall(struct.pack(">I", len(data)) + data)

    def receive(self) -> smb2.SMB2Packet:
        header = self._read(4)
        return smb2.SMB2Packet(self._read(struct.unpack(">I", header)[0] & 0x00FFFFFF))

    def _read(self, length: int) -> bytes:
        data = b""
        while len(data) < length:
            chunk = self._socket.recv(length - len(data))
            if not chunk:
                raise AssertionError("the relay closed the connection")
            data += chunk
        return data

    def negotiate(self) -> smb2.SMB2Packet:
        body = smb2.SMB2Negotiate()
        body["SecurityMode"] = smb2.SMB2_NEGOTIATE_SIGNING_ENABLED
        body["Capabilities"] = 0
        body["ClientGuid"] = b"V" * 16
        body["Dialects"] = [smb2.SMB2_DIALECT_002, smb2.SMB2_DIALECT_21]
        body["DialectCount"] = 2
        self.send(smb2.SMB2_NEGOTIATE, body)
        return self.receive()

    def session_setup(self, blob: bytes) -> smb2.SMB2Packet:
        body = smb2.SMB2SessionSetup()
        body["SecurityMode"] = smb2.SMB2_NEGOTIATE_SIGNING_ENABLED
        body["SecurityBufferLength"] = len(blob)
        body["Buffer"] = blob
        self.send(smb2.SMB2_SESSION_SETUP, body)
        return self.receive()

    def close(self) -> None:
        self._socket.close()


def response_blob(packet: smb2.SMB2Packet) -> bytes:
    """The security buffer of a session setup response."""
    body = smb2.SMB2SessionSetup_Response(packet["Data"])
    offset = body["SecurityBufferOffset"] - 64
    return bytes(packet["Data"])[offset : offset + body["SecurityBufferLength"]]


@pytest.fixture
def relay():
    listeners = []
    victims = []

    def start(**options):
        listener = SmbRelayListener(port=0, address="127.0.0.1", **options)
        _, port = listener.bind()
        listeners.append(listener)

        def connect():
            victim = Victim(port)
            victims.append(victim)
            return victim

        return listener, connect

    yield start
    for victim in victims:
        victim.close()
    for listener in listeners:
        listener.close()


def serve(listener, target, timeout=5):
    """Run serve_once on a thread and hand back a joiner returning its outcome."""
    outcome: list = []

    def run():
        try:
            outcome.append(("ok", listener.serve_once(target, timeout=timeout)))
        except BaseException as exc:  # noqa: BLE001 - re-raised in the joiner
            outcome.append(("error", exc))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    def join():
        thread.join(timeout + 5)
        assert outcome, "serve_once did not finish"
        kind, value = outcome[0]
        if kind == "error":
            raise value
        return value

    return join


def authenticate(victim, *, read_response=True):
    """Drive the victim's half, returning what it put on the wire and what came back."""
    negotiate = ntlm.getNTLMSSPType1("WORKSTATION", VICTIM_DOMAIN, False)
    initial = SPNEGO_NegTokenInit()
    initial["MechTypes"] = [MECH]
    initial["MechToken"] = negotiate.getData()
    first = victim.session_setup(initial.getData())
    challenge = bytes(SPNEGO_NegTokenResp(response_blob(first))["ResponseToken"])

    authenticate_message, _ = ntlm.getNTLMSSPType3(
        negotiate, challenge, VICTIM_USER, "secret", VICTIM_DOMAIN
    )
    token = SPNEGO_NegTokenResp()
    token["ResponseToken"] = authenticate_message.getData()
    if not read_response:
        # The relay may fail before replying, so the response is not waited for.
        victim.send(smb2.SMB2_SESSION_SETUP, _session_body(token.getData()))
        second = None
    else:
        second = victim.session_setup(token.getData())
    return {
        "negotiate": negotiate.getData(),
        "challenge": challenge,
        "authenticate": authenticate_message.getData(),
        "first": first,
        "second": second,
    }


def test_a_relayed_authentication_passes_through_unchanged(relay):
    listener, connect = relay()
    target = FakeTarget()
    join = serve(listener, target)
    victim = connect()

    negotiated = victim.negotiate()
    exchange = authenticate(victim)
    identity = join()

    assert negotiated["Status"] == nt_errors.STATUS_SUCCESS
    assert smb2.SMB2Negotiate_Response(negotiated["Data"])["DialectRevision"] == (
        smb2.SMB2_DIALECT_21
    )
    # The challenge the victim saw is exactly the one the target produced.
    assert exchange["challenge"] == challenge_message()
    assert exchange["first"]["Status"] == nt_errors.STATUS_MORE_PROCESSING_REQUIRED
    # Both NTLM messages reached the target byte for byte.
    assert target.negotiate_messages == [exchange["negotiate"]]
    assert target.authenticate_messages == [exchange["authenticate"]]
    assert identity == RelayedIdentity(
        domain=VICTIM_DOMAIN, username=VICTIM_USER, workstation="WORKSTATION"
    )
    assert str(identity) == f"{VICTIM_DOMAIN}\\{VICTIM_USER}"
    # The victim is dismissed rather than left waiting for a session.
    assert exchange["second"]["Status"] == nt_errors.STATUS_LOGON_FAILURE


def test_the_challenge_assigns_a_nonzero_session_id(relay):
    """A real SMB2 client refuses to continue on session 0 and restarts the handshake
    (MS-SMB2 3.3.5.5.3), so the challenge must carry a server-assigned, non-zero
    SessionID, and the dismissal must keep it.
    """
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.negotiate()
    exchange = authenticate(victim)
    join()

    # Round one is answered on session 0; the challenge assigns the real id.
    assert exchange["first"]["SessionID"] != 0
    assert exchange["second"]["SessionID"] == exchange["first"]["SessionID"]


def test_the_relay_offers_signing_without_requiring_it(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    negotiated = victim.negotiate()

    body = smb2.SMB2Negotiate_Response(negotiated["Data"])
    assert body["SecurityMode"] == smb2.SMB2_NEGOTIATE_SIGNING_ENABLED
    blob = bytes(body["Buffer"])
    assert MECH in SPNEGO_NegTokenInit(blob)["MechTypes"]
    victim.close()
    with pytest.raises(TransportError):
        join()


def test_a_target_refusing_the_authentication_is_reported(relay):
    listener, connect = relay()
    target = FakeTarget(complete_error=TransportError("Extended Protection rejected it"))
    join = serve(listener, target)
    victim = connect()

    victim.negotiate()
    authenticate(victim, read_response=False)

    with pytest.raises(TransportError, match="Extended Protection"):
        join()
    # The authentication did reach the target; only the CA refused it.
    assert len(target.authenticate_messages) == 1


def test_a_target_failing_the_challenge_is_reported(relay):
    listener, connect = relay()
    target = FakeTarget(challenge_error=TransportError("does not offer NTLM"))
    join = serve(listener, target)
    victim = connect()

    victim.negotiate()
    initial = SPNEGO_NegTokenInit()
    initial["MechTypes"] = [MECH]
    initial["MechToken"] = ntlm.getNTLMSSPType1("WORKSTATION", VICTIM_DOMAIN, False).getData()
    victim.send(smb2.SMB2_SESSION_SETUP, _session_body(initial.getData()))

    with pytest.raises(TransportError, match="does not offer NTLM"):
        join()


def _session_body(blob: bytes):
    body = smb2.SMB2SessionSetup()
    body["SecurityBufferLength"] = len(blob)
    body["Buffer"] = blob
    return body


def smb1_negotiate(*dialects: bytes) -> bytes:
    """An SMB1 SMB_COM_NEGOTIATE, the way a Windows client opens a connection."""
    header = b"\xffSMB" + bytes([0x72]) + b"\0" * 27
    buffer = b"".join(b"\x02" + dialect for dialect in dialects)
    return header + b"\x00" + struct.pack("<H", len(buffer)) + buffer


def test_a_multi_protocol_negotiate_is_answered_in_smb2(relay):
    """A current Windows client opens with SMB1 while offering SMB2 (MS-SMB2 3.2.4.2.1)."""
    listener, connect = relay()
    target = FakeTarget()
    join = serve(listener, target)
    victim = connect()

    victim.send_raw(smb1_negotiate(b"NT LM 0.12\x00", b"SMB 2.002\x00", b"SMB 2.???\x00"))
    answer = victim.receive()
    exchange = authenticate(victim)
    identity = join()

    # The reply is SMB2, with message id 0, so the client continues in SMB2.
    assert answer["Command"] == smb2.SMB2_NEGOTIATE
    assert answer["MessageID"] == 0
    body = smb2.SMB2Negotiate_Response(answer["Data"])
    assert body["DialectRevision"] == smb2.SMB2_DIALECT_002
    assert body["SecurityMode"] == smb2.SMB2_NEGOTIATE_SIGNING_ENABLED
    # And the authentication relays normally from there.
    assert identity == RelayedIdentity(
        domain=VICTIM_DOMAIN, username=VICTIM_USER, workstation="WORKSTATION"
    )
    assert target.authenticate_messages == [exchange["authenticate"]]


def test_the_upgrade_is_refused_when_smb2_support_is_off(relay):
    listener, connect = relay(smb2=False)
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.send_raw(smb1_negotiate(b"NT LM 0.12\x00", b"SMB 2.???\x00"))

    with pytest.raises(TransportError, match="SMB2 support is switched off"):
        join()


def test_a_native_smb2_client_still_works_when_the_upgrade_is_off(relay):
    # The flag gates the SMB1 opening only; a client that speaks SMB2 outright is fine.
    listener, connect = relay(smb2=False)
    target = FakeTarget()
    join = serve(listener, target)
    victim = connect()

    victim.negotiate()
    exchange = authenticate(victim)

    assert join() == RelayedIdentity(
        domain=VICTIM_DOMAIN, username=VICTIM_USER, workstation="WORKSTATION"
    )
    assert target.authenticate_messages == [exchange["authenticate"]]


def test_a_client_offering_only_smb1_dialects_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.send_raw(smb1_negotiate(b"NT LM 0.12\x00", b"LANMAN2.1\x00"))

    with pytest.raises(TransportError, match="no SMB2 dialect"):
        join()


def test_an_smb1_command_other_than_a_negotiation_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    # SMB_COM_SESSION_SETUP_ANDX rather than a negotiation.
    victim.send_raw(b"\xffSMB" + bytes([0x73]) + b"\0" * 27)

    with pytest.raises(TransportError, match="other than a negotiation"):
        join()


def test_a_session_setup_before_negotiating_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    initial = SPNEGO_NegTokenInit()
    initial["MechTypes"] = [MECH]
    initial["MechToken"] = ntlm.getNTLMSSPType1("WORKSTATION", VICTIM_DOMAIN, False).getData()
    victim.send(smb2.SMB2_SESSION_SETUP, _session_body(initial.getData()))

    with pytest.raises(TransportError, match="before negotiating"):
        join()


def test_a_non_ntlm_token_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.negotiate()
    initial = SPNEGO_NegTokenInit()
    initial["MechTypes"] = [MECH]
    initial["MechToken"] = b"not an NTLM message"
    victim.send(smb2.SMB2_SESSION_SETUP, _session_body(initial.getData()))

    with pytest.raises(TransportError, match="not an NTLM NEGOTIATE"):
        join()


def test_a_restarted_handshake_is_rechallenged_and_completes(relay):
    """A victim that restarts NTLM after the challenge sends a fresh NEGOTIATE in the
    second round, not the AUTHENTICATE. mseven (MS-EVEN) does this intermittently, and
    the coerced authentication is spent once, so the relay honours the restart with a
    fresh challenge rather than abandoning it. The victim then completes against that
    second challenge, and the target is challenged twice but authenticated once.
    """
    listener, connect = relay()
    target = FakeTarget()
    join = serve(listener, target)
    victim = connect()

    victim.negotiate()
    first_negotiate = ntlm.getNTLMSSPType1("WORKSTATION", VICTIM_DOMAIN, False)
    initial = SPNEGO_NegTokenInit()
    initial["MechTypes"] = [MECH]
    initial["MechToken"] = first_negotiate.getData()
    # Round one is a genuine NEGOTIATE, so the relay challenges and latches challenged.
    victim.session_setup(initial.getData())

    # Round two restarts: another NEGOTIATE rather than the AUTHENTICATE. The relay
    # re-challenges instead of failing.
    second_negotiate = ntlm.getNTLMSSPType1("WORKSTATION", VICTIM_DOMAIN, False)
    restart = SPNEGO_NegTokenResp()
    restart["ResponseToken"] = second_negotiate.getData()
    rechallenged = victim.session_setup(restart.getData())
    assert rechallenged["Status"] == nt_errors.STATUS_MORE_PROCESSING_REQUIRED
    challenge = bytes(SPNEGO_NegTokenResp(response_blob(rechallenged))["ResponseToken"])

    # Round three completes against the challenge the restart was answered with.
    authenticate_message, _ = ntlm.getNTLMSSPType3(
        second_negotiate, challenge, VICTIM_USER, "secret", VICTIM_DOMAIN
    )
    token = SPNEGO_NegTokenResp()
    token["ResponseToken"] = authenticate_message.getData()
    victim.session_setup(token.getData())

    identity = join()
    assert identity == RelayedIdentity(
        domain=VICTIM_DOMAIN, username=VICTIM_USER, workstation="WORKSTATION"
    )
    # The restart was forwarded as a second challenge; only the final AUTHENTICATE completed.
    assert target.negotiate_messages == [first_negotiate.getData(), second_negotiate.getData()]
    assert target.authenticate_messages == [authenticate_message.getData()]


def test_endless_handshake_restarts_are_capped(relay):
    """A victim that only ever restarts, never completing, cannot spin one connection
    forever: the relay gives up after a bounded number of restarts.
    """
    listener, connect = relay()
    target = FakeTarget()
    join = serve(listener, target)
    victim = connect()

    victim.negotiate()
    initial = SPNEGO_NegTokenInit()
    initial["MechTypes"] = [MECH]
    initial["MechToken"] = ntlm.getNTLMSSPType1("WORKSTATION", VICTIM_DOMAIN, False).getData()
    victim.session_setup(initial.getData())

    # Restart once past the cap; each restart is a fresh NEGOTIATE. The restart that
    # trips the cap is not answered, so reading its response fails as the relay closes.
    for _ in range(MAX_HANDSHAKE_RESTARTS + 1):
        restart = SPNEGO_NegTokenResp()
        restart["ResponseToken"] = ntlm.getNTLMSSPType1(
            "WORKSTATION", VICTIM_DOMAIN, False
        ).getData()
        try:
            victim.session_setup(restart.getData())
        except AssertionError:
            break

    with pytest.raises(TransportError, match="kept restarting the NTLM handshake"):
        join()
    # Every restart up to the cap was challenged; none authenticated.
    assert len(target.negotiate_messages) == MAX_HANDSHAKE_RESTARTS + 1
    assert target.authenticate_messages == []


def test_a_malformed_spnego_token_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.negotiate()
    # An untrusted victim can send anything; impacket parses SPNEGO by raising.
    victim.send(smb2.SMB2_SESSION_SETUP, _session_body(b"\x60\x04not spnego"))

    with pytest.raises(TransportError, match="SPNEGO token could not be read"):
        join()


def test_a_token_that_is_neither_spnego_nor_ntlm_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.negotiate()
    victim.send(smb2.SMB2_SESSION_SETUP, _session_body(b"\x01\x02\x03\x04"))

    with pytest.raises(TransportError, match="not an NTLM negotiation"):
        join()


def test_an_empty_token_is_refused(relay):
    listener, connect = relay()
    join = serve(listener, FakeTarget())
    victim = connect()

    victim.negotiate()
    victim.send(smb2.SMB2_SESSION_SETUP, _session_body(b""))

    with pytest.raises(TransportError, match="no authentication token"):
        join()


def test_no_victim_within_the_timeout_is_reported(relay):
    listener, _ = relay()

    with pytest.raises(TransportError, match="within 0 seconds"):
        listener.serve_once(FakeTarget(), timeout=0.2)


def test_serving_without_binding_is_refused():
    with pytest.raises(TransportError, match="was not bound"):
        SmbRelayListener(port=0).serve_once(FakeTarget(), timeout=1)


def test_a_port_already_held_is_reported(relay):
    listener, _ = relay()
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("127.0.0.1", 0))
    held.listen(1)
    port = held.getsockname()[1]

    try:
        with pytest.raises(ConfigurationError, match="cannot be bound"):
            SmbRelayListener(port=port, address="127.0.0.1").bind()
    finally:
        held.close()
