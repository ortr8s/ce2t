"""Offline Kerberos request encoding and identity binding."""

from __future__ import annotations

import pytest
from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AP_REQ,
    TGS_REQ,
    Authenticator,
)
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.types import Principal
from pyasn1.codec.der import decoder, encoder

from ce2t.codecs import kerberos
from ce2t.models.constants import PKINIT_ENCTYPES


def test_build_as_req_checksum_covers_the_bare_request_body() -> None:
    client = Principal("administrator", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    as_req, body_der = kerberos.build_as_req(client, "EXAMPLE.TEST", 12345)
    # The returned body bytes are the bare KDC-REQ-BODY SEQUENCE, not the [4]-tagged field.
    assert body_der[0] == 0x30
    assert kerberos._der_value(encoder.encode(as_req["req-body"])) == body_der
    assert encoder.encode(as_req)  # the whole AS-REQ still encodes


def test_u2u_tgs_requests_a_self_ticket_with_enc_tkt_in_skey(fake_tgt) -> None:
    session_key = Key(18, b"\x11" * 32)
    request = decoder.decode(
        kerberos.build_u2u_tgs(fake_tgt(18), session_key, 12345), asn1Spec=TGS_REQ()
    )[0]
    body = request["req-body"]
    assert [str(x) for x in body["sname"]["name-string"]] == ["administrator"]
    assert len(body["additional-tickets"]) == 1
    assert body["kdc-options"].asBinary()[constants.KDCOptions.enc_tkt_in_skey.value] == "1"
    assert [int(e) for e in body["etype"]] == list(PKINIT_ENCTYPES)
    assert int(body["nonce"]) == 12345


@pytest.mark.parametrize("session_etype", [17, 18, 23])
def test_u2u_authenticator_uses_the_issued_identity_and_session_key(fake_tgt, session_etype):
    # The AS request may have used an alias and another realm. Only the issued identity is
    # accepted here, so callers cannot accidentally reuse the original request's identity.
    tgt = fake_tgt(18, username="canonical-account", realm="CANONICAL.TEST")
    key = Key(session_etype, b"\x33" * _enctype_table[session_etype].keysize)
    request = decoder.decode(kerberos.build_u2u_tgs(tgt, key, 1), asn1Spec=TGS_REQ())[0]
    ap_req = decoder.decode(bytes(request["padata"][0]["padata-value"]), asn1Spec=AP_REQ())[0]
    assert int(ap_req["authenticator"]["etype"]) == session_etype
    plain = _enctype_table[session_etype].decrypt(key, 7, bytes(ap_req["authenticator"]["cipher"]))
    authenticator = decoder.decode(plain, asn1Spec=Authenticator())[0]
    assert str(authenticator["crealm"]) == "CANONICAL.TEST"
    assert [str(x) for x in authenticator["cname"]["name-string"]] == ["canonical-account"]
    assert str(request["req-body"]["realm"]) == "CANONICAL.TEST"
    assert [str(x) for x in request["req-body"]["sname"]["name-string"]] == ["canonical-account"]
