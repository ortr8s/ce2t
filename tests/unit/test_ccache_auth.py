from __future__ import annotations

import base64
import os
import time
from io import StringIO
from pathlib import Path
from unittest.mock import Mock

import pytest
from impacket.krb5 import constants
from impacket.krb5.ccache import CCache, CountedOctetString, Credential, Header, KeyBlockV4, Times
from impacket.krb5.ccache import Principal as CCachePrincipal
from impacket.krb5.types import Principal as KerberosPrincipal
from rich.console import Console

from ce2t.application.session_manager import SessionManager
from ce2t.config.settings import Settings
from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.output.console import ConsoleRenderer
from ce2t.shell.commands import ConnectCommand
from ce2t.shell.interactive_shell import InteractiveShell
from ce2t.shell.session_context import RuntimeContext
from ce2t.transport import ccache
from ce2t.transport.auth import AuthMethod, ConnectionSettings, CredentialMaterial
from ce2t.transport.ldap import _auth_arguments
from ce2t.transport.rpc_worker import kerberos_tickets, smb_rpc, split_secret, use_kerberos


def _write_ccache(path: Path, principal: str = "alice", realm: str = "LAB.LOCAL") -> None:
    cache = CCache()
    header = Header()
    header["tag"], header["taglen"], header["tagdata"] = 1, 8, b"\x00" * 8
    cache.headers = [header]
    owner = KerberosPrincipal(principal, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    owner.realm = realm
    stored = CCachePrincipal()
    stored.fromPrincipal(owner)
    cache.principal = stored
    cache.credentials = []
    cache.saveFile(str(path))


@pytest.fixture
def inline_ticket(tmp_path):
    """A synthetic, unencrypted test ticket; never submitted to a KDC."""
    from impacket.krb5.asn1 import Ticket
    from pyasn1.codec.der import encoder

    source = tmp_path / "ticket.ccache"
    _write_ccache(source)
    cache = CCache(source.read_bytes())
    source.unlink()
    server = CCachePrincipal()
    server.fromPrincipal(KerberosPrincipal("krbtgt/LAB.LOCAL@LAB.LOCAL", type=2))
    ticket = Ticket()
    ticket["tkt-vno"] = 5
    ticket["realm"] = "LAB.LOCAL"
    ticket["sname"]["name-type"] = 2
    ticket["sname"]["name-string"][0] = "krbtgt"
    ticket["sname"]["name-string"][1] = "LAB.LOCAL"
    ticket["enc-part"]["etype"] = 18
    ticket["enc-part"]["cipher"] = b"synthetic-ticket"
    credential = Credential()
    credential["client"], credential["server"] = cache.principal, server
    credential["key"] = KeyBlockV4()
    credential["key"]["keytype"] = 18
    credential["key"]["keylen"] = 32
    credential["key"]["keyvalue"] = b"\x11" * 32
    credential["time"] = Times()
    credential["time"]["authtime"] = credential["time"]["starttime"] = int(time.time())
    credential["time"]["endtime"] = int(time.time()) + 3600
    credential["tktflags"] = 0x40000000
    credential.ticket = CountedOctetString()
    credential.ticket["data"] = encoder.encode(ticket)
    credential.ticket["length"] = len(credential.ticket["data"])
    credential.secondTicket = CountedOctetString()
    credential.secondTicket["data"], credential.secondTicket["length"] = b"", 0
    cache.credentials = [credential]
    return base64.b64encode(cache.getData()).decode()


def test_from_path_reads_the_client_principal(tmp_path: Path) -> None:
    cache_file = tmp_path / "ticket.ccache"
    _write_ccache(cache_file, "operator", "EXAMPLE.TEST")
    resolved = ccache.from_path(cache_file)
    assert (resolved.username, resolved.domain) == ("operator", "EXAMPLE.TEST")
    assert resolved.secret == str(cache_file)
    assert cache_file.exists()  # a user's own file is never deleted


def test_from_path_rejects_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="does not exist"):
        ccache.from_path(tmp_path / "absent.ccache")


def test_from_path_keeps_the_full_principal_and_resolves_relative_paths(tmp_path, monkeypatch):
    _write_ccache(tmp_path / "ticket.ccache", "service/host")
    monkeypatch.chdir(tmp_path)
    resolved = ccache.from_path(Path("ticket.ccache"))
    assert resolved.secret == str(tmp_path / "ticket.ccache")
    assert resolved.username == "service/host"


def test_empty_client_name_is_rejected(tmp_path):
    path = tmp_path / "ticket.ccache"
    _write_ccache(path)
    cache = CCache.loadFile(str(path))
    cache.principal.components = []
    cache.principal.header["num_components"] = 0
    cache.saveFile(str(path))
    with pytest.raises(ConfigurationError, match="no client name"):
        ccache.from_path(path)


@pytest.fixture
def no_cache_files(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Inline ccache must not access a file")

    for name in ("builtins.open", "os.open", "tempfile.mkstemp"):
        monkeypatch.setattr(name, forbidden)
    monkeypatch.setattr(Path, "write_bytes", forbidden)
    monkeypatch.setattr(Path, "write_text", forbidden)
    monkeypatch.setattr(CCache, "loadFile", forbidden)
    monkeypatch.setattr(CCache, "saveFile", forbidden)


def test_from_base64_stays_in_memory(tmp_path: Path, monkeypatch) -> None:
    source = tmp_path / "ticket.ccache"
    _write_ccache(source, "alice", "LAB.LOCAL")
    blob = base64.b64encode(source.read_bytes()).decode()
    source.unlink()
    monkeypatch.setattr("tempfile.mkstemp", Mock(side_effect=AssertionError("file created")))
    resolved = ccache.from_base64(blob[:20] + " \n" + blob[20:])
    assert (resolved.username, resolved.domain) == ("alice", "LAB.LOCAL")
    assert resolved.secret == f"base64:{blob}"
    assert blob not in repr(resolved)
    assert not list(tmp_path.iterdir())


def test_from_base64_rejects_non_base64() -> None:
    with pytest.raises(ConfigurationError, match="not a path, a loot number"):
        ccache.from_base64("this is not base64 !!!")


def test_from_base64_rejects_a_valid_base64_that_is_not_a_ccache() -> None:
    with pytest.raises(ConfigurationError, match="could not be parsed"):
        ccache.from_base64(base64.b64encode(b"garbage bytes").decode())


def test_invalid_base64_cache_never_accesses_files(no_cache_files) -> None:
    with pytest.raises(ConfigurationError):
        ccache.from_base64(base64.b64encode(b"garbage bytes").decode())


def _service_cache(inline_ticket, enctype=18):
    from impacket.krb5.asn1 import Ticket
    from pyasn1.codec.der import decoder, encoder

    cache = ccache.decode_base64(inline_ticket)
    credential = cache.credentials[0]
    credential["server"].fromPrincipal(KerberosPrincipal("ldap/dc.lab.local@LAB.LOCAL", type=2))
    credential["key"]["keytype"] = enctype
    credential["key"]["keylen"] = 32 if enctype == 18 else 16
    credential["key"]["keyvalue"] = b"\x11" * credential["key"]["keylen"]
    ticket = decoder.decode(credential.ticket["data"], asn1Spec=Ticket())[0]
    ticket["sname"]["name-string"][0] = "ldap"
    ticket["sname"]["name-string"][1] = "dc.lab.local"
    credential.ticket["data"] = encoder.encode(ticket)
    credential.ticket["length"] = len(credential.ticket["data"])
    return cache


def _server_response(token, key, *, wrapped=True, bad_time=False):
    """Decrypt the client authenticator and return an encrypted server proof."""
    from impacket.krb5.asn1 import AP_REP, AP_REQ, Authenticator, EncAPRepPart
    from impacket.krb5.crypto import _enctype_table
    from impacket.spnego import GSSAPI, SPNEGO_NegTokenInit, SPNEGO_NegTokenResp, TypesMech
    from pyasn1.codec.der import decoder, encoder

    negotiation = SPNEGO_NegTokenInit(token)
    assert negotiation["MechTypes"] == [TypesMech["MS KRB5 - Microsoft Kerberos 5"]]
    envelope = GSSAPI(negotiation["MechToken"])
    assert envelope["OID"] == TypesMech["KRB5 - Kerberos 5"]
    assert envelope["Payload"][:2] == b"\x01\x00"
    request = decoder.decode(envelope["Payload"][2:], asn1Spec=AP_REQ())[0]
    assert request["ap-options"][constants.APOptions.mutual_required.value] == 1
    assert list(map(str, request["ticket"]["sname"]["name-string"])) == ["ldap", "dc.lab.local"]
    cipher = _enctype_table[key.enctype]
    clear = cipher.decrypt(key, 11, request["authenticator"]["cipher"].asOctets())
    authenticator = decoder.decode(clear, asn1Spec=Authenticator())[0]
    proof = EncAPRepPart()
    proof["ctime"] = str(authenticator["ctime"])
    proof["cusec"] = (int(authenticator["cusec"]) + int(bad_time)) % 1000000
    reply = AP_REP()
    reply["pvno"], reply["msg-type"] = 5, 15
    reply["enc-part"]["etype"] = key.enctype
    reply["enc-part"]["cipher"] = cipher.encrypt(key, 12, encoder.encode(proof), None)
    response_token = encoder.encode(reply)
    if wrapped:
        envelope = GSSAPI()
        envelope["UUID"] = TypesMech["KRB5 - Kerberos 5"]
        envelope["Payload"] = b"\x02\x00" + response_token
        response_token = envelope.getData()
    response = SPNEGO_NegTokenResp()
    response["NegState"] = b"\x00"
    response["SupportedMech"] = TypesMech["MS KRB5 - Microsoft Kerberos 5"]
    response["ResponseToken"] = response_token
    return response.getData(), authenticator


@pytest.mark.parametrize("enctype", [18, 17, 23])
@pytest.mark.parametrize("wrapped", [False, True])
def test_portable_ldap_cache_token(inline_ticket, no_cache_files, monkeypatch, enctype, wrapped):
    import sys

    from impacket.krb5.crypto import Key
    from impacket.krb5.gssapi import GSS_C_MUTUAL_FLAG, CheckSumField

    monkeypatch.setitem(sys.modules, "gssapi", None)
    monkeypatch.setenv("KRB5CCNAME", "unrelated.ccache")
    cache = _service_cache(inline_ticket, enctype)
    secret = "base64:" + base64.b64encode(cache.getData()).decode()
    kdc = Mock(side_effect=AssertionError("Matching service ticket needs no KDC"))
    monkeypatch.setattr(ccache, "getKerberosTGS", kdc)
    binding = b"\x44" * 16
    token, verify = ccache.ldap_bind_token(secret, "dc.lab.local", "192.0.2.10", binding)
    key = Key(enctype, cache.credentials[0]["key"]["keyvalue"])
    response, auth = _server_response(token, key, wrapped=wrapped)
    assert str(auth["crealm"]) == "LAB.LOCAL"
    assert list(map(str, auth["cname"]["name-string"])) == ["alice"]
    assert int(auth["cksum"]["cksumtype"]) == 0x8003
    checksum = CheckSumField(auth["cksum"]["checksum"].asOctets())
    assert checksum["Bnd"] == binding
    assert checksum["Flags"] & GSS_C_MUTUAL_FLAG
    verify(response)
    with pytest.raises(TransportError, match="mutual authentication failed"):
        verify(response[:-1] + bytes([response[-1] ^ 1]))
    bad_response, _ = _server_response(token, key, bad_time=True)
    with pytest.raises(TransportError, match="mutual authentication failed"):
        verify(bad_response)
    with pytest.raises(TransportError, match="mutual authentication failed"):
        verify(b"malformed-secret-response")
    assert os.environ["KRB5CCNAME"] == "unrelated.ccache"


@pytest.mark.parametrize("version", [3, 4])
def test_ldap_file_cache_and_v3_use_selected_dc(inline_ticket, tmp_path, monkeypatch, version):
    from impacket.krb5.ccache import KeyBlockV3

    cache = ccache.decode_base64(inline_ticket)
    credential = cache.credentials[0]
    if version == 3:
        header = Credential.CredentialHeaderV3()
        header.fields.update(credential.header.fields)
        header["key"] = KeyBlockV3()
        header["key"].fields.update(credential["key"].fields)
        credential.header = header
        data = b"\x05\x03" + cache.principal.getData() + credential.getData()
    else:
        data = cache.getData()
    source = tmp_path / "selected.ccache"
    source.write_bytes(data)
    service = _service_cache(inline_ticket).credentials[0].toTGS()
    kdc = Mock(return_value=(service["KDC_REP"], service["cipher"], None, service["sessionKey"]))
    monkeypatch.setattr(ccache, "getKerberosTGS", kdc)
    for secret in (str(source), "base64:" + base64.b64encode(data).decode()):
        token, verify = ccache.ldap_bind_token(secret, "dc.lab.local", "192.0.2.10", b"\0" * 16)
        response, _ = _server_response(token, service["sessionKey"])
        verify(response)
        args = kdc.call_args.args
        assert str(args[0]) == "ldap/dc.lab.local@LAB.LOCAL"
        assert args[1:3] == ("LAB.LOCAL", "192.0.2.10")
        assert args[5].contents == b"\x11" * 32
    assert source.read_bytes() == data


@pytest.mark.parametrize("expired", [False, True])
def test_ldap_rejects_unusable_cache(inline_ticket, no_cache_files, expired):
    cache = _service_cache(inline_ticket)
    if expired:
        cache.credentials[0]["time"]["endtime"] = 1
    else:
        cache.credentials[0]["server"].fromPrincipal(KerberosPrincipal("cifs/dc.lab.local@LAB.LOCAL"))
    secret = "base64:" + base64.b64encode(cache.getData()).decode()
    with pytest.raises(TransportError, match="expired" if expired else "no TGT or ticket"):
        ccache.ldap_bind_token(secret, "dc.lab.local", "192.0.2.10", b"\0" * 16)


@pytest.mark.parametrize("service", ["host", "cifs"])
def test_inline_rpc_uses_matching_service_ticket(inline_ticket, no_cache_files, service):
    cache = ccache.decode_base64(inline_ticket)
    credential = cache.credentials[0]
    credential["server"].fromPrincipal(KerberosPrincipal(f"{service}/ca.lab.local@LAB.LOCAL"))
    secret = "base64:" + base64.b64encode(cache.getData()).decode()
    payload = {"address": "192.0.2.20", "remote_name": "ca.lab.local",
               "method": "kerberos", "secret": secret}
    tickets = kerberos_tickets(payload, service)
    assert set(tickets) == {"TGS"}
    assert tickets["TGS"]["sessionKey"].contents == b"\x11" * 32
    payload["remote_name"] = "other.lab.local"
    with pytest.raises(TransportError, match="no TGT or ticket"):
        kerberos_tickets(payload, service)


@pytest.mark.parametrize("failure", [None, OSError("secret details"), KeyboardInterrupt()])
def test_ldap_clears_secret_after_connect(inline_ticket, no_cache_files, monkeypatch, failure):
    from ce2t.transport.ldap import open_connection

    connection = Mock()
    connection.open.side_effect = failure
    monkeypatch.setattr("ce2t.transport.ldap._KerberosConnection", Mock(return_value=connection))
    credentials = CredentialMaterial("alice", f"base64:{inline_ticket}", AuthMethod.KERBEROS)
    if failure is None:
        open_connection(_settings(), credentials, read_only=True)
    else:
        with pytest.raises(KeyboardInterrupt if isinstance(failure, KeyboardInterrupt)
                           else TransportError):
            open_connection(_settings(), credentials, read_only=True)
        connection.unbind.assert_called_once()
    assert connection.password is None
    assert connection._ccache is None


def test_inline_smb_rpc_uses_tickets_without_file_lookup(
    inline_ticket, no_cache_files, monkeypatch,
):
    monkeypatch.setenv("KRB5CCNAME", "unrelated.ccache")
    factory = Mock()
    monkeypatch.setattr("ce2t.transport.rpc_worker.transport.SMBTransport", factory)
    smb_rpc({
        "address": "192.0.2.20", "remote_name": "ca.lab.local", "domain": "lab.local",
        "username": "alice", "secret": f"base64:{inline_ticket}", "method": "kerberos",
    }, r"\cert")
    assert factory.call_args.kwargs["TGT"]["sessionKey"].contents == b"\x11" * 32
    assert os.environ["KRB5CCNAME"] == "unrelated.ccache"


def test_inline_rpc_rejects_cache_without_usable_ticket(tmp_path, monkeypatch):
    source = tmp_path / "empty.ccache"
    _write_ccache(source)
    blob = base64.b64encode(source.read_bytes()).decode()
    monkeypatch.setenv("KRB5CCNAME", "unrelated.ccache")
    with pytest.raises(TransportError, match="no TGT or ticket"):
        kerberos_tickets({
            "address": "192.0.2.20", "method": "kerberos", "secret": f"base64:{blob}",
        })


def test_split_secret_empties_credentials_for_kerberos() -> None:
    payload = {"secret": "op.ccache", "method": "kerberos"}
    assert split_secret(payload) == ("", "", "")


def test_use_kerberos_points_krb5ccname_at_the_cache(monkeypatch) -> None:
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    assert use_kerberos({"secret": "op.ccache", "method": "password"}) is False
    assert "KRB5CCNAME" not in os.environ
    assert use_kerberos({"secret": "op.ccache", "method": "kerberos"}) is True
    assert os.environ["KRB5CCNAME"] == "op.ccache"


def _settings() -> ConnectionSettings:
    return ConnectionSettings(dc_ip="192.0.2.10", dc_host_name="dc.lab.local", domain="lab.local")


def test_auth_arguments_binds_kerberos_over_sasl(monkeypatch) -> None:
    from ldap3 import KERBEROS, SASL

    monkeypatch.setenv("KRB5CCNAME", "original.ccache")
    credentials = CredentialMaterial(
        username="alice", secret="op.ccache", method=AuthMethod.KERBEROS
    )
    arguments = _auth_arguments(_settings(), credentials)
    assert arguments == {
        "authentication": SASL,
        "sasl_mechanism": KERBEROS,
        "sasl_credentials": ("dc.lab.local",),
        "user": "alice@LAB.LOCAL",
        "ccache": credentials,
    }
    assert os.environ["KRB5CCNAME"] == "original.ccache"


def test_auth_arguments_keeps_simple_and_ntlm_unchanged() -> None:
    password = CredentialMaterial("alice", "pw", method=AuthMethod.PASSWORD)
    assert _auth_arguments(_settings(), password) == {
        "authentication": "SIMPLE",
        "user": "alice@lab.local",
        "password": "pw",
    }
    ntlm = CredentialMaterial("alice", "lm:nt", method=AuthMethod.NTLM_HASH)
    arguments = _auth_arguments(_settings(), ntlm)
    assert arguments["user"] == "LAB\\alice"
    assert arguments["authentication"] == "NTLM"


def test_smb_and_rpc_both_use_kerberos(monkeypatch) -> None:
    from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_GSS_NEGOTIATE

    monkeypatch.delenv("KRB5CCNAME", raising=False)
    transport = Mock()
    factory = Mock(return_value=transport)
    monkeypatch.setattr("ce2t.transport.rpc_worker.transport.SMBTransport", factory)
    _, dce = smb_rpc({
        "address": "192.0.2.20", "remote_name": "ca.lab.local", "domain": "lab.local",
        "username": "alice", "secret": "ticket.ccache", "method": "kerberos",
        "kdc_host": "192.0.2.10",
    }, r"\cert")
    assert factory.call_args.kwargs["password"] == ""
    assert factory.call_args.kwargs["remoteName"] == "ca.lab.local"
    transport.set_kerberos.assert_called_once_with(True, kdcHost="192.0.2.10")
    dce.set_auth_type.assert_called_once_with(RPC_C_AUTHN_GSS_NEGOTIATE)


@pytest.mark.parametrize(("module_name", "operation"), [
    ("ca.csra_worker", "collect"),
    ("ca.security_worker", "security_operation"),
    ("enrollment.admin_worker", "resubmit"),
    ("enrollment.wcce_worker", "request_certificate"),
    ("enrollment.wcce_worker", "retrieve_certificate"),
])
@pytest.mark.parametrize("inline", [False, True])
def test_dcom_uses_kerberos_and_preserves_the_service_hostname(
    monkeypatch, module_name, operation, inline, inline_ticket,
) -> None:
    from importlib import import_module

    module = import_module(f"ce2t.transport.{module_name}")
    monkeypatch.delenv("KRB5CCNAME", raising=False)
    factory = Mock(side_effect=RuntimeError("stop before network access"))
    monkeypatch.setattr(module, "DCOMConnection", factory)
    getattr(module, operation)({
        "address": "192.0.2.20", "remote_name": "ca.lab.local", "domain": "lab.local",
        "username": "alice", "secret": f"base64:{inline_ticket}" if inline else "ticket.ccache",
        "method": "kerberos",
        "kdc_host": "192.0.2.10", "request_id": 7, "operation": "read",
    })
    assert factory.call_count == 1
    args, kwargs = factory.call_args
    assert args == ("ca.lab.local",)
    assert kwargs["remoteHost"] == "192.0.2.20"
    assert kwargs["doKerberos"] is True
    assert kwargs["kdcHost"] == "192.0.2.10"
    assert kwargs["password"] == ""
    if inline:
        assert kwargs["TGT"]["sessionKey"].contents == b"\x11" * 32
        assert "KRB5CCNAME" not in os.environ
    else:
        assert os.environ["KRB5CCNAME"] == "ticket.ccache"


@pytest.mark.parametrize(("code", "expected"), [
    (7, "service principal is unknown"), (32, "ticket has expired"),
    (37, "clock skew"), (1234, "request rejected"),
])
def test_kerberos_failure_is_redacted_and_closes_ldap(monkeypatch, code, expected):
    from impacket.krb5.kerberosv5 import KerberosError

    from ce2t.transport.ldap import open_connection

    connection = Mock()
    connection.bind.side_effect = KerberosError(code)
    monkeypatch.setattr("ce2t.transport.ldap._KerberosConnection", Mock(return_value=connection))
    with pytest.raises(TransportError, match=expected) as failure:
        open_connection(
            _settings(), CredentialMaterial("alice", "ticket.ccache", AuthMethod.KERBEROS),
            read_only=True,
        )
    assert f"Kerberos code {code}" in str(failure.value)
    connection.unbind.assert_called_once()
    assert connection.password is None
    assert connection._ccache is None


@pytest.fixture
def kerberos_bind(monkeypatch, inline_ticket):
    from ldap3 import KERBEROS, NONE, SASL, Server

    from ce2t.transport.ldap import _KerberosConnection

    cache = _service_cache(inline_ticket)
    secret = "base64:" + base64.b64encode(cache.getData()).decode()
    connection = _KerberosConnection(
        Server("192.0.2.10", get_info=NONE), authentication=SASL, sasl_mechanism=KERBEROS,
        user="alice@LAB.LOCAL", sasl_credentials=("dc.lab.local",),
        ccache=CredentialMaterial("alice", secret, AuthMethod.KERBEROS), raise_exceptions=True,
    )
    assert secret not in repr(connection)
    connection.closed = False
    connection.send = Mock()

    def receive(_):
        request = connection.send.call_args.args[1]["authentication"]["sasl"]
        assert str(request["mechanism"]) == "GSS-SPNEGO"
        key = cache.credentials[0].toTGS()["sessionKey"]
        response, _ = _server_response(bytes(request["credentials"]), key)
        connection.result = {"result": 0, "saslCreds": response}
        return [connection.result]

    connection.post_send_single_response = receive
    return connection


def test_kerberos_bind_verifies_server_before_success(kerberos_bind, no_cache_files):
    connection = kerberos_bind
    assert connection.bind()
    assert connection.bound
    assert not connection.sasl_in_progress
    assert connection.password is None
    assert connection._ccache is None
    assert connection.send.call_count == 1


@pytest.mark.parametrize("result", [0, 14, 49, 8])
def test_kerberos_bind_rejects_missing_proof_and_server_failures(kerberos_bind, result):
    connection = kerberos_bind

    def receive(_):
        connection.result = {"result": result, "description": "rejected"}
        return [connection.result]

    connection.post_send_single_response = receive
    if result in (0, 14):
        with pytest.raises(TransportError):
            connection.bind()
    else:
        assert not connection.bind()
    assert not connection.bound
    assert not connection.sasl_in_progress
    assert connection.password is None
    assert connection._ccache is None
    assert connection.send.call_count == 1


def test_kerberos_bind_supplies_tls_channel_binding(kerberos_bind, monkeypatch):
    from ce2t.transport import ldap

    connection = kerberos_bind
    connection.server.ssl = True
    connection.socket = Mock()
    connection.socket.getpeercert.return_value = b"server-certificate"
    binding = Mock(return_value=b"\x55" * 16)
    monkeypatch.setattr(ldap, "channel_binding", binding)
    token = Mock(wraps=ldap.ldap_bind_token)
    monkeypatch.setattr(ldap, "ldap_bind_token", token)
    assert connection.bind()
    binding.assert_called_once_with(b"server-certificate")
    assert token.call_args.args[1:] == ("dc.lab.local", "192.0.2.10", b"\x55" * 16)


@pytest.mark.parametrize(("username", "domain"), [
    ("bob", "lab.local"), ("alice@other.local", "lab.local"), ("alice", "other.local"),
])
def test_mismatched_cache_identity_is_rejected(tmp_path, monkeypatch, username, domain):
    from dataclasses import replace

    source = tmp_path / "ticket.ccache"
    _write_ccache(source)
    resolved = ccache.from_path(source)
    command = ConnectCommand(Mock(), Mock(), secret_reader=lambda _: "ticket")
    monkeypatch.setattr(command, "_resolve_ccache", lambda _: resolved)
    with pytest.raises(ConfigurationError, match="must match"):
        command._read_credential(replace(_settings(), domain=domain), username, AuthMethod.KERBEROS)
    assert source.exists()


@pytest.mark.parametrize("error", [TransportError("bind failed"), KeyboardInterrupt()])
def test_failed_connect_clears_credentials(tmp_path, monkeypatch, error):
    source = tmp_path / "ticket.ccache"
    _write_ccache(source)
    directory = Mock()
    directory.connect.side_effect = error
    monkeypatch.setattr(
        "ce2t.application.session_manager.Ldap3DirectoryTransport", Mock(return_value=directory)
    )
    credentials = CredentialMaterial("alice", str(source), AuthMethod.KERBEROS)
    manager = SessionManager()
    with pytest.raises(type(error)):
        manager.connect(_settings(), credentials)
    assert source.exists()
    assert credentials.secret == ""
    assert not manager.connected


class _FakeDirectory:
    """Stands in for the ldap transport so a Kerberos connect can succeed without a DC."""

    connected = False

    def __init__(self, settings, credentials) -> None:
        self.security_summary = "LDAPS (Kerberos)"
        self.credentials = credentials

    def connect(self) -> None:
        self.connected = True

    def close(self) -> None:
        self.connected = False


@pytest.mark.parametrize("username", ["", "alice", "ALICE@LAB.LOCAL"])
@pytest.mark.parametrize("cache_input", ["base64", "path", "loot"])
def test_kerberos_connect_and_scan_use_ticket_identity(
    tmp_path: Path, monkeypatch, username: str, cache_input: str,
) -> None:
    from types import SimpleNamespace

    scan = Mock(return_value=SimpleNamespace(snapshot=None, findings=()))
    monkeypatch.setattr("ce2t.application.scan.all.ScanService.run", scan)
    monkeypatch.setattr(
        "ce2t.application.session_manager.Ldap3DirectoryTransport", _FakeDirectory
    )
    source = tmp_path / "source.ccache"
    _write_ccache(source)
    blob = base64.b64encode(source.read_bytes()).decode()
    blob = blob[:40] + " \n" * 300 + blob[40:]
    output = StringIO()
    context = RuntimeContext(Settings(workspace_root=tmp_path))
    loot = context.workspace.add_artifact("ccache", str(source), "alice@LAB.LOCAL", "cert/auth")
    secret = {"base64": blob, "path": str(source), "loot": str(loot)}[cache_input]
    renderer = ConsoleRenderer(Console(file=output, force_terminal=False, color_system=None))
    shell = InteractiveShell(context, renderer, secret_reader=lambda _: secret)
    context.connection_values["USERNAME"] = username
    try:
        for line in (
            "set DC_IP 192.0.2.10",
            "set DC_HOST_NAME dc.lab.local",
            "set DOMAIN lab.local",
            "set CA_HOST_NAME ca.lab.local",
            "set AUTH_METHOD kerberos",
            "connect",
        ):
            shell.dispatch(line)
        assert context.session_manager.connected
        credentials = context.session_manager.credentials_copy()
        assert credentials.method.value == "kerberos"
        assert credentials.username == "alice"  # taken from the ticket, USERNAME was unset
        assert credentials.kdc_host == "192.0.2.10"
        expected = "base64:" + "".join(blob.split()) if cache_input == "base64" else str(source)
        assert credentials.secret == expected
        owned = context.session_manager._credentials
        credentials.clear()
        shell.dispatch("use scan/all")
        shell.dispatch("run")
        scan.assert_called_once()
        assert scan.call_args.args[1:3] == ("lab.local", "alice")
        assert scan.call_args.kwargs["credentials"].username == "alice"
        assert scan.call_args.kwargs["credentials"].secret == ""
        assert owned.secret == expected
        assert "identity changed" not in output.getvalue()

        # Explicitly selecting a different actor must still require a new bind.
        shell.dispatch("set USERNAME bob")
        shell.dispatch("run")
        scan.assert_called_once()
        assert "identity changed; reconnect" in output.getvalue()
    finally:
        context.close()
    assert owned.secret == ""
    assert source.exists()
