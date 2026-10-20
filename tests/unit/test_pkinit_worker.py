"""Offline coverage for the PKINIT worker's non-network parts: AS-REQ assembly and the
UnPAC-the-hash PAC decoding. The live KDC exchange itself is a manual lab step."""
from __future__ import annotations

import pytest
from impacket.dcerpc.v5.rpcrt import TypeSerialization1
from impacket.krb5 import constants
from impacket.krb5.asn1 import AS_REP, TGS_REQ, seq_set
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.pac import (
    NTLM_SUPPLEMENTAL_CREDENTIAL,
    PAC_CREDENTIAL_DATA,
    PAC_CREDENTIAL_INFO,
    PAC_INFO_BUFFER,
    PACTYPE,
    SECPKG_SUPPLEMENTAL_CRED,
)
from impacket.krb5.types import Principal
from pyasn1.codec.der import decoder, encoder

from ce2t.transport import pkinit_worker as worker

_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"


def _credential_plaintext(nt_hash: str, flags: int = worker._NTLM_NT_PASSWORD_PRESENT) -> bytes:
    """The decrypted PAC_CREDENTIAL_DATA as a KDC serializes it: NDR type-1 header, then body."""
    ntlm = NTLM_SUPPLEMENTAL_CREDENTIAL()
    ntlm["Version"] = 0
    ntlm["Flags"] = flags
    ntlm["LmPassword"] = b"\x00" * 16
    ntlm["NtPassword"] = bytes.fromhex(nt_hash)
    ntlm_bytes = ntlm.getData()

    cred = SECPKG_SUPPLEMENTAL_CRED()
    cred["PackageName"] = "NTLM"
    cred["CredentialSize"] = len(ntlm_bytes)
    cred["Credentials"] = list(ntlm_bytes)
    data = PAC_CREDENTIAL_DATA()
    data["CredentialCount"] = 1
    data["Credentials"].append(cred)
    # TypeSerialization1 header + the 4-byte referent of the top-level pointer + the NDR body.
    return TypeSerialization1().getData() + b"\x00\x00\x00\x01" + data.getData()


def _pac_with_credential(plaintext: bytes, key: Key) -> bytes:
    info = PAC_CREDENTIAL_INFO()
    info["Version"] = 0
    info["EncryptionType"] = key.enctype
    info["SerializedData"] = _enctype_table[key.enctype].encrypt(
        key, worker._KU_PAC_CREDENTIAL, plaintext, None
    )
    buffer = info.getData()
    entry = PAC_INFO_BUFFER()
    entry["ulType"] = worker._PAC_CREDENTIAL_INFO
    entry["cbBufferSize"] = len(buffer)
    entry["Offset"] = 8 + worker._PAC_INFO_BUFFER_LEN  # after the PACTYPE header and this entry
    pac = PACTYPE()
    pac["cBuffers"] = 1
    pac["Version"] = 0
    pac["Buffers"] = entry.getData() + buffer
    return pac.getData()


def test_credential_data_is_parsed_after_the_ndr_serialization_header() -> None:
    assert worker._nt_from_credential_data(_credential_plaintext(_NT)) == _NT


@pytest.mark.parametrize(
    ("nt_hash", "flags"),
    [
        ("00" * 16, worker._NTLM_NT_PASSWORD_PRESENT),  # the N bit is set but the field is empty
        (_NT, 0),  # a real-looking hash the KDC did not mark as present
    ],
)
def test_an_absent_nt_hash_is_refused_rather_than_reported_as_zeros(
    nt_hash: str, flags: int
) -> None:
    with pytest.raises(ValueError, match="no NT hash"):
        worker._nt_from_credential_data(_credential_plaintext(nt_hash, flags))


def test_nthash_from_pac_locates_decrypts_and_extracts_the_hash() -> None:
    key = Key(18, b"\x22" * 32)  # aes256
    pac_data = _pac_with_credential(_credential_plaintext(_NT), key)
    assert worker._nthash_from_pac(pac_data, key) == _NT


def test_nthash_from_pac_without_a_credential_buffer_is_reported() -> None:
    # A PAC whose only buffer is some other type (logon info) carries no NT hash.
    entry = PAC_INFO_BUFFER()
    entry["ulType"] = 1  # PAC_LOGON_INFO, not the credential buffer
    entry["cbBufferSize"] = 8
    entry["Offset"] = 8 + worker._PAC_INFO_BUFFER_LEN
    pac = PACTYPE()
    pac["cBuffers"] = 1
    pac["Version"] = 0
    pac["Buffers"] = entry.getData() + b"\x00" * 8
    with pytest.raises(ValueError, match="no PKINIT credential buffer"):
        worker._nthash_from_pac(pac.getData(), Key(18, b"\x22" * 32))


def _fake_tgt(ticket_etype: int) -> bytes:
    """A structurally valid AS-REP carrying a ticket, enough to drive the TGS-REQ builder."""
    as_rep = AS_REP()
    as_rep["pvno"] = 5
    as_rep["msg-type"] = int(constants.ApplicationTagNumbers.AS_REP.value)
    as_rep["crealm"] = "EXAMPLE.TEST"
    client = Principal("administrator", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(as_rep, "cname", client.components_to_asn1)
    ticket = seq_set(as_rep, "ticket")
    ticket["tkt-vno"] = 5
    ticket["realm"] = "EXAMPLE.TEST"
    server = Principal("krbtgt/EXAMPLE.TEST", type=constants.PrincipalNameType.NT_SRV_INST.value)
    seq_set(ticket, "sname", server.components_to_asn1)
    tkt_enc = ticket.setComponentByName("enc-part").getComponentByName("enc-part")
    tkt_enc["etype"] = ticket_etype
    tkt_enc["kvno"] = 2
    tkt_enc["cipher"] = b"\x00" * 16
    rep_enc = as_rep.setComponentByName("enc-part").getComponentByName("enc-part")
    rep_enc["etype"] = ticket_etype
    rep_enc["cipher"] = b"\x00" * 16
    return encoder.encode(as_rep)


def test_build_as_req_checksum_covers_the_bare_request_body() -> None:
    client = Principal("administrator", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    as_req, body_der = worker._build_as_req(client, "EXAMPLE.TEST", 12345)
    # The returned body bytes are the bare KDC-REQ-BODY SEQUENCE, not the [4]-tagged field.
    assert body_der[0] == 0x30
    assert worker._der_value(encoder.encode(as_req["req-body"])) == body_der
    assert encoder.encode(as_req)  # the whole AS-REQ still encodes


def test_u2u_tgs_requests_a_self_ticket_with_enc_tkt_in_skey(monkeypatch) -> None:
    client = Principal("administrator", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    cipher = _enctype_table[18]
    session_key = Key(18, b"\x11" * 32)
    captured: dict[str, bytes] = {}
    monkeypatch.setattr(
        worker, "sendReceive", lambda msg, domain, kdc: captured.setdefault("msg", msg) or b"x"
    )
    worker._u2u_tgs(_fake_tgt(18), cipher, session_key, client, "EXAMPLE.TEST", "10.0.0.1")

    request = decoder.decode(captured["msg"], asn1Spec=TGS_REQ())[0]
    body = request["req-body"]
    assert [str(x) for x in body["sname"]["name-string"]] == ["administrator"]
    assert len(body["additional-tickets"]) == 1
    options = body["kdc-options"].asBinary()
    assert options[constants.KDCOptions.enc_tkt_in_skey.value] == "1"
    # A Windows KDC answers KDC_ERR_ETYPE_NOSUPP to a one-entry etype list, so the request
    # advertises the same enctypes as the AS-REQ rather than just the session key's.
    assert [int(e) for e in body["etype"]] == list(worker._ETYPES)


def test_u2u_tgs_uses_the_session_key_enctype_not_the_as_reply_enctype(monkeypatch) -> None:
    # The TGT session key can differ in enctype from the AS reply; the authenticator and ticket
    # decryption must follow the session key. _unpac_nthash derives the cipher from it.
    client = Principal("administrator", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    session_key = Key(17, b"\x33" * 16)  # aes128 session key; AS reply key below is aes256
    captured: dict[str, int] = {}

    def fake_u2u(tgt_arg, cipher, session, *rest):
        captured["cipher_enctype"] = cipher.enctype
        raise RuntimeError("stop after the cipher is chosen")

    monkeypatch.setattr(worker, "_u2u_tgs", fake_u2u)
    with pytest.raises(RuntimeError):
        worker._unpac_nthash(
            _fake_tgt(17), session_key, Key(18, b"\x44" * 32), client, "EXAMPLE.TEST", "10.0.0.1"
        )
    assert captured["cipher_enctype"] == 17  # the session key's enctype, not the AS reply's 18
