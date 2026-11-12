"""The ICPR relay target against a loopback DCE/RPC endpoint (ESC11).

The fake speaks just enough of the protocol to authenticate a connection by its bind and
answer CertServerRequest. What the tests pin down is that the NTLM messages travel
unchanged in a connect-level bind, and that an authentication the CA did not accept is
noticed before a certificate request is spent on it.
"""

import socket
import struct
import threading

import pytest
from impacket.dcerpc.v5 import icpr
from impacket.dcerpc.v5.rpcrt import (
    MSRPC_AUTH3,
    MSRPC_BIND,
    MSRPC_BINDACK,
    MSRPC_BINDNAK,
    MSRPC_CONT_RESULT_ACCEPT,
    MSRPC_FAULT,
    MSRPC_REQUEST,
    MSRPC_RESPONSE,
    RPC_C_AUTHN_LEVEL_CONNECT,
    RPC_C_AUTHN_WINNT,
    SEC_TRAILER,
    CtxItem,
    CtxItemResult,
    MSRPCBind,
    MSRPCBindAck,
    MSRPCHeader,
    MSRPCRequestHeader,
    MSRPCRespHeader,
)
from test_relay_http import AUTHENTICATE, CHALLENGE, NEGOTIATE

from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.models.certificate import Disposition
from ce2t.transport.relay import icpr_enrollment
from ce2t.transport.relay.icpr_enrollment import IcprEnrollment

HOST = "127.0.0.1"
ACCESS_DENIED = 0x00000005
OPERATION_OUT_OF_RANGE = 0x1C010002
ISSUED, PENDING = 3, 5
COMMON_HEADER = 16


class FakeIcpr:
    """An ICertPassage endpoint authenticated per connection by its bind, as certsrv's is."""

    def __init__(
        self,
        certificate=b"",
        *,
        accept=True,
        acknowledge=True,
        enforce_encryption=False,
        disposition=ISSUED,
        message="",
    ):
        self.certificate, self.accept, self.acknowledge = certificate, accept, acknowledge
        self.enforce_encryption, self.disposition, self.message = (
            enforce_encryption,
            disposition,
            message,
        )
        self.connections = 0
        self.binds: list[tuple[int, int, bytes, bytes]] = []
        self.authentications: list[bytes] = []
        self.requests: list[tuple[str, str, bytes]] = []
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.bind((HOST, 0))
        self._socket.listen(5)
        self.port = self._socket.getsockname()[1]
        self.binding = f"ncacn_ip_tcp:{HOST}[{self.port}]"
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self._socket.close()

    def _accept(self):
        while True:
            try:
                connection, _ = self._socket.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(connection,), daemon=True).start()

    def _serve(self, connection):
        with connection:
            while True:
                data = _read_pdu(connection)
                if data is None:
                    return
                header = MSRPCHeader(data)
                if header["type"] == MSRPC_BIND:
                    connection.sendall(self._bind(header))
                elif header["type"] == MSRPC_AUTH3:
                    # An AUTH3 is never answered.
                    self.authentications.append(bytes(header["auth_data"]))
                elif header["type"] == MSRPC_REQUEST:
                    connection.sendall(self._request(MSRPCRequestHeader(data)))

    def _bind(self, header):
        bind = MSRPCBind(header["pduData"])
        trailer = SEC_TRAILER(header["sec_trailer"])
        item = CtxItem(bind["ctx_items"])
        self.binds.append(
            (
                trailer["auth_type"],
                trailer["auth_level"],
                bytes(item["AbstractSyntax"]),
                bytes(header["auth_data"]),
            )
        )
        response = MSRPCBindAck()
        response["type"] = MSRPC_BINDACK if self.acknowledge else MSRPC_BINDNAK
        response["flags"] = header["flags"]
        response["call_id"] = header["call_id"]
        response["max_tfrag"] = bind["max_tfrag"]
        response["max_rfrag"] = bind["max_rfrag"]
        response["assoc_group"] = 0x1234
        response["SecondaryAddr"] = str(self.port)
        response["SecondaryAddrLen"] = len(str(self.port)) + 1
        unaligned = (response["SecondaryAddrLen"] + MSRPCBindAck._SIZE) % 4
        response["Pad"] = b"\0" * ((4 - unaligned) % 4)
        result = CtxItemResult()
        result["Result"] = MSRPC_CONT_RESULT_ACCEPT
        result["TransferSyntax"] = item["TransferSyntax"]
        response["ctx_num"] = 1
        response["ctx_items"] = result.getData()
        response["sec_trailer"] = header["sec_trailer"]
        response["auth_data"] = CHALLENGE
        response["auth_len"] = len(CHALLENGE)
        # The generic header does not count the acknowledgement's own fields.
        response["frag_len"] = len(response.getData())
        return response.getData()

    def _request(self, request):
        authenticated = bool(self.authentications) and self.accept
        if not authenticated:
            return _fault(request, ACCESS_DENIED)
        if request["op_num"] != icpr.CertServerRequest.opnum:
            return _fault(request, OPERATION_OUT_OF_RANGE)
        if self.enforce_encryption:
            return _fault(request, ACCESS_DENIED)
        call = icpr.CertServerRequest(request["pduData"])
        self.requests.append(
            (
                str(call["pwszAuthority"]).rstrip("\0"),
                b"".join(call["pctbAttribs"]["pb"]).decode("utf-16le").rstrip("\0"),
                b"".join(call["pctbRequest"]["pb"]),
            )
        )
        answer = icpr.CertServerRequestResponse()
        answer["pdwRequestId"] = 14
        answer["pdwDisposition"] = self.disposition
        answer["pctbCert"] = icpr_enrollment.blob(b"")
        issued = self.certificate if self.disposition == ISSUED else b""
        answer["pctbEncodedCert"] = icpr_enrollment.blob(issued)
        answer["pctbDispositionMessage"] = icpr_enrollment.blob(
            self.message.encode("utf-16le")
        )
        response = MSRPCRespHeader()
        response["type"] = MSRPC_RESPONSE
        response["call_id"] = request["call_id"]
        # The call's return code follows the output parameters.
        response["pduData"] = answer.getData() + struct.pack("<L", 0)
        return response.get_packet()


def _fault(request, status):
    response = MSRPCRespHeader()
    response["type"] = MSRPC_FAULT
    response["call_id"] = request["call_id"]
    response["pduData"] = struct.pack("<LL", status, 0)
    return response.get_packet()


def _read_pdu(connection):
    data = b""
    length = COMMON_HEADER
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            return None
        data += chunk
        if len(data) == COMMON_HEADER:
            length = struct.unpack("<H", data[8:10])[0]
    return data


@pytest.fixture
def icpr_server(monkeypatch):
    """Start fake CAs and point the endpoint mapper lookup at the latest one."""
    servers = []

    def start(**options):
        server = FakeIcpr(**options)
        servers.append(server)
        # The mapper connection itself lands on the fake, which simply ignores it.
        monkeypatch.setattr(icpr_enrollment, "ENDPOINT_MAPPER_PORT", server.port)
        monkeypatch.setattr(
            icpr_enrollment.epm, "hept_map", lambda *args, **kwargs: server.binding
        )
        return server

    yield start
    for server in servers:
        server.close()


def relayed(server):
    """A target that has been through the whole authentication."""
    target = IcprEnrollment("ca01.lab.com", "LAB-CA", address=HOST)
    target.challenge(NEGOTIATE)
    target.complete(AUTHENTICATE)
    return target


def test_the_endpoint_is_resolved_and_reached_without_binding(icpr_server):
    server = icpr_server()
    target = IcprEnrollment("ca01.lab.com", "LAB-CA", address=HOST)

    assert target.negotiate() == server.binding
    # Nothing was authenticated or left open for the wait that follows.
    assert server.binds == []
    target.close()


def test_the_ntlm_messages_travel_unchanged_in_a_connect_level_bind(icpr_server):
    server = icpr_server()
    target = IcprEnrollment("ca01.lab.com", "LAB-CA", address=HOST)
    try:
        assert target.challenge(NEGOTIATE) == CHALLENGE
        target.complete(AUTHENTICATE)
    finally:
        target.close()

    assert server.binds == [
        (RPC_C_AUTHN_WINNT, RPC_C_AUTHN_LEVEL_CONNECT, icpr.MSRPC_UUID_ICPR, NEGOTIATE)
    ]
    assert server.authentications == [AUTHENTICATE]


def test_a_rejected_authentication_is_noticed_before_enrolling(icpr_server):
    server = icpr_server(accept=False)
    target = IcprEnrollment("ca01.lab.com", "LAB-CA", address=HOST)
    try:
        target.challenge(NEGOTIATE)
        with pytest.raises(TransportError, match="rejected the relayed authentication"):
            target.complete(AUTHENTICATE)
    finally:
        target.close()

    assert server.requests == []


def test_a_refused_bind_is_reported(icpr_server):
    icpr_server(acknowledge=False)
    target = IcprEnrollment("ca01.lab.com", "LAB-CA", address=HOST)
    try:
        with pytest.raises(TransportError, match="refused the relayed bind"):
            target.challenge(NEGOTIATE)
    finally:
        target.close()


def test_an_issued_certificate_is_returned(icpr_server):
    server = icpr_server(certificate=b"0\x82der-certificate")
    target = relayed(server)
    try:
        outcome = target.enroll(b"0\x82pkcs10", "Machine")
    finally:
        target.close()

    assert outcome.disposition is Disposition.ISSUED
    assert outcome.request_id == 14
    assert outcome.certificate == b"0\x82der-certificate"
    assert outcome.errors == ()
    assert server.requests == [("LAB-CA", "CertificateTemplate:Machine", b"0\x82pkcs10")]


def test_a_pending_request_keeps_its_id_and_message(icpr_server):
    server = icpr_server(disposition=PENDING, message="Taken Under Submission")
    target = relayed(server)
    try:
        outcome = target.enroll(b"0\x82pkcs10", "Machine")
    finally:
        target.close()

    assert outcome.disposition is Disposition.PENDING
    assert outcome.request_id == 14
    assert outcome.message == "Taken Under Submission"
    assert outcome.certificate is None


def test_a_ca_enforcing_packet_privacy_is_named_as_such(icpr_server):
    server = icpr_server(enforce_encryption=True)
    target = relayed(server)
    try:
        outcome = target.enroll(b"0\x82pkcs10", "Machine")
    finally:
        target.close()

    assert outcome.disposition is Disposition.FAILED
    assert "IF_ENFORCEENCRYPTICERTREQUEST" in outcome.errors[0]
    assert server.requests == []


def test_an_unresolvable_endpoint_is_reported_before_any_bind(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind((HOST, 0))
        closed_port = probe.getsockname()[1]
    monkeypatch.setattr(icpr_enrollment, "ENDPOINT_MAPPER_PORT", closed_port)
    target = IcprEnrollment("ca01.lab.com", "LAB-CA", address=HOST)

    with pytest.raises(TransportError, match="endpoint mapper of ca01.lab.com"):
        target.negotiate()


@pytest.mark.parametrize(("host", "name"), [("", "LAB-CA"), ("ca01.lab.com", "")])
def test_the_host_and_ca_name_are_required(host, name):
    with pytest.raises(ConfigurationError):
        IcprEnrollment(host, name)
