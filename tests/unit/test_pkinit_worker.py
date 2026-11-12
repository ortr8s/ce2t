"""Offline PKINIT exchange orchestration with synthetic KDC responses."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
from impacket.krb5.asn1 import (
    AP_REQ,
    TGS_REQ,
    Authenticator,
)
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.kerberosv5 import KerberosError
from pyasn1.codec.der import decoder

from ce2t.transport import pkinit_worker as worker

_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"


@pytest.mark.parametrize("session_etype", [17, 18, 23])
@pytest.mark.parametrize("reply_etype", [17, 18, 23])
def test_unpac_decrypts_complete_service_ticket(
    monkeypatch,
    session_etype,
    reply_etype,
    fake_tgt,
    credential_plaintext,
    pac_with_credential,
    service_reply,
) -> None:
    session_key = Key(session_etype, b"\x11" * _enctype_table[session_etype].keysize)
    reply_key = Key(reply_etype, b"\x22" * _enctype_table[reply_etype].keysize)
    pac = pac_with_credential(credential_plaintext(_NT), reply_key)
    response = service_reply(pac, session_key)
    calls = []

    def exchange(message, domain, kdc):
        calls.append((domain, kdc))
        request = decoder.decode(message, asn1Spec=TGS_REQ())[0]
        ap_req = decoder.decode(bytes(request["padata"][0]["padata-value"]), asn1Spec=AP_REQ())[0]
        plain = _enctype_table[session_etype].decrypt(
            session_key, 7, bytes(ap_req["authenticator"]["cipher"])
        )
        authenticator = decoder.decode(plain, asn1Spec=Authenticator())[0]
        assert str(authenticator["crealm"]) == "EXAMPLE.TEST"
        assert [str(x) for x in authenticator["cname"]["name-string"]] == ["administrator"]
        assert int(ap_req["authenticator"]["etype"]) == session_etype
        additional = request["req-body"]["additional-tickets"][0]
        assert bytes(ap_req["ticket"]["enc-part"]["cipher"]) == bytes(
            additional["enc-part"]["cipher"]
        )
        assert str(additional["realm"]) == "EXAMPLE.TEST"
        assert [str(x) for x in additional["sname"]["name-string"]] == ["krbtgt", "EXAMPLE.TEST"]
        return response

    monkeypatch.setattr(worker, "sendReceive", exchange)
    assert (
        worker._unpac_nthash(fake_tgt(18), session_key, reply_key, "EXAMPLE.TEST", "192.0.2.1")
        == _NT
    )
    assert calls == [("EXAMPLE.TEST", "192.0.2.1")]


@pytest.fixture
def as_exchange(monkeypatch, fake_tgt):
    """Isolate AS cryptography to exercise the worker's sequencing and error boundaries."""
    tgt = fake_tgt(18, username="canonical-account", realm="CANONICAL.TEST")
    session_key = Key(17, b"\x33" * 16)
    monkeypatch.setattr(worker.pkinit, "load_private_key", Mock())
    monkeypatch.setattr(worker.pkinit, "build_pa_pk_as_req", Mock(return_value=b"padata"))
    monkeypatch.setattr(worker.pkinit, "parse_pa_pk_as_rep", Mock(return_value=4))
    monkeypatch.setattr(worker.kerberos, "pk_as_rep_value", Mock(return_value=b"padata"))
    monkeypatch.setattr(worker.kerberos, "session_key", Mock(return_value=session_key))
    cache = Mock()
    cache.getData.return_value = b"synthetic-cache"
    monkeypatch.setattr(worker, "CCache", Mock(return_value=cache))
    exchange = Mock(return_value=tgt)
    monkeypatch.setattr(worker, "sendReceive", exchange)
    payload = {
        "domain": "requested.test",
        "username": "login-alias",
        "address": "192.0.2.1",
        "certificate": "",
        "key": "",
        "want_nthash": True,
    }
    return payload, exchange


def test_hash_exchange_uses_the_kdc_canonical_identity(monkeypatch, as_exchange) -> None:
    payload, exchange = as_exchange

    def capture_pac(reply, session_key):
        request = decoder.decode(exchange.call_args.args[0], asn1Spec=TGS_REQ())[0]
        ap_req = decoder.decode(bytes(request["padata"][0]["padata-value"]), asn1Spec=AP_REQ())[0]
        plain = _enctype_table[session_key.enctype].decrypt(
            session_key, 7, bytes(ap_req["authenticator"]["cipher"])
        )
        authenticator = decoder.decode(plain, asn1Spec=Authenticator())[0]
        assert str(authenticator["crealm"]) == "CANONICAL.TEST"
        assert [str(x) for x in authenticator["cname"]["name-string"]] == ["canonical-account"]
        assert [str(x) for x in request["req-body"]["sname"]["name-string"]] == [
            "canonical-account"
        ]
        return b"pac"

    monkeypatch.setattr(worker.kerberos, "pac_from_tgs", capture_pac)
    monkeypatch.setattr(worker.pac, "nthash_from_pac", Mock(return_value=_NT))
    result = worker.obtain_credentials(payload)
    assert result["identity"] == "canonical-account@CANONICAL.TEST"
    assert result["nthash"] == _NT
    assert result["errors"] == []
    assert exchange.call_count == 2
    assert exchange.call_args_list[0].args[1:] == ("REQUESTED.TEST", "192.0.2.1")
    assert exchange.call_args_list[1].args[1:] == ("CANONICAL.TEST", "192.0.2.1")


@pytest.mark.parametrize(
    ("failure", "message"),
    [
        (KerberosError(14), "the KDC returned KDC_ERR_ETYPE_NOSUPP"),
        (ValueError("The service ticket carried no PAC"), "The service ticket carried no PAC"),
        (RuntimeError("sensitive details"), "UnPAC-the-hash failed (RuntimeError)"),
    ],
)
def test_hash_failure_keeps_the_tgt_and_reports_only_safe_details(as_exchange, failure, message):
    payload, exchange = as_exchange
    exchange.side_effect = [exchange.return_value, failure]
    result = worker.obtain_credentials(payload)
    assert result["authenticated"] is True
    assert bytes.fromhex(result["ccache"]) == b"synthetic-cache"
    assert result["nthash"] is None
    assert message in result["errors"][0]
    assert "sensitive details" not in str(result["errors"])


def test_hash_recovery_is_only_requested_when_enabled(as_exchange) -> None:
    payload, exchange = as_exchange
    payload["want_nthash"] = False
    result = worker.obtain_credentials(payload)
    assert result["authenticated"] is True
    assert result["nthash"] is None
    assert result["errors"] == []
    assert exchange.call_count == 1
