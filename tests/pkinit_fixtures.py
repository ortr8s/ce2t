"""Synthetic Kerberos/PAC builders shared by offline codec and worker tests."""

from __future__ import annotations

import pytest
from impacket.dcerpc.v5.rpcrt import TypeSerialization1
from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AD_IF_RELEVANT,
    AS_REP,
    TGS_REP,
    EncTicketPart,
    seq_set,
)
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
from pyasn1.codec.der import encoder


def _credential_plaintext(nt_hash: str, flags: int = 0x2) -> bytes:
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


@pytest.fixture
def credential_plaintext():
    return _credential_plaintext


def _pac_with_credential(plaintext: bytes, key: Key) -> bytes:
    info = PAC_CREDENTIAL_INFO()
    info["Version"] = 0
    info["EncryptionType"] = key.enctype
    info["SerializedData"] = _enctype_table[key.enctype].encrypt(key, 16, plaintext, None)
    buffer = info.getData()
    entry = PAC_INFO_BUFFER()
    entry["ulType"] = 2
    entry["cbBufferSize"] = len(buffer)
    entry["Offset"] = 8 + 16  # after the PACTYPE header and this entry
    pac = PACTYPE()
    pac["cBuffers"] = 1
    pac["Version"] = 0
    pac["Buffers"] = entry.getData() + buffer
    return pac.getData()


@pytest.fixture
def pac_with_credential():
    return _pac_with_credential


def _fake_tgt(
    ticket_etype: int, username: str = "administrator", realm: str = "EXAMPLE.TEST"
) -> bytes:
    """A structurally valid AS-REP carrying a ticket, enough to drive the TGS-REQ builder."""
    as_rep = AS_REP()
    as_rep["pvno"] = 5
    as_rep["msg-type"] = int(constants.ApplicationTagNumbers.AS_REP.value)
    as_rep["crealm"] = realm
    client = Principal(username, type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    seq_set(as_rep, "cname", client.components_to_asn1)
    ticket = seq_set(as_rep, "ticket")
    ticket["tkt-vno"] = 5
    ticket["realm"] = realm
    server = Principal(f"krbtgt/{realm}", type=constants.PrincipalNameType.NT_SRV_INST.value)
    seq_set(ticket, "sname", server.components_to_asn1)
    tkt_enc = ticket.setComponentByName("enc-part").getComponentByName("enc-part")
    tkt_enc["etype"] = ticket_etype
    tkt_enc["kvno"] = 2
    tkt_enc["cipher"] = b"\x00" * 16
    rep_enc = as_rep.setComponentByName("enc-part").getComponentByName("enc-part")
    rep_enc["etype"] = ticket_etype
    rep_enc["cipher"] = b"\x00" * 16
    return encoder.encode(as_rep)


@pytest.fixture
def fake_tgt():
    return _fake_tgt


def _service_reply(pac_data: bytes, session_key: Key) -> bytes:
    """Build a synthetic U2U reply using protocol key usages, independent of worker constants."""
    client = Principal("administrator", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    enc_ticket = EncTicketPart()
    enc_ticket["flags"] = constants.encodeFlags([])
    enc_ticket["key"]["keytype"] = session_key.enctype
    enc_ticket["key"]["keyvalue"] = session_key.contents
    enc_ticket["crealm"] = "EXAMPLE.TEST"
    seq_set(enc_ticket, "cname", client.components_to_asn1)
    enc_ticket["transited"]["tr-type"] = 0
    enc_ticket["transited"]["contents"] = b""
    enc_ticket["authtime"] = "20261020000000Z"
    enc_ticket["endtime"] = "20261021000000Z"
    relevant = AD_IF_RELEVANT()
    relevant[0]["ad-type"] = 128  # AD-WIN2K-PAC
    relevant[0]["ad-data"] = pac_data
    enc_ticket["authorization-data"][0]["ad-type"] = 1  # AD-IF-RELEVANT
    enc_ticket["authorization-data"][0]["ad-data"] = encoder.encode(relevant)

    reply = TGS_REP()
    reply["pvno"] = 5
    reply["msg-type"] = 13
    reply["crealm"] = "EXAMPLE.TEST"
    seq_set(reply, "cname", client.components_to_asn1)
    ticket = seq_set(reply, "ticket")
    ticket["tkt-vno"] = 5
    ticket["realm"] = "EXAMPLE.TEST"
    seq_set(ticket, "sname", client.components_to_asn1)
    ticket["enc-part"]["etype"] = session_key.enctype
    ticket["enc-part"]["cipher"] = _enctype_table[session_key.enctype].encrypt(
        session_key, 2, encoder.encode(enc_ticket), None
    )
    # The UnPAC path reads only the ticket, not the outer TGS reply encrypted part.
    reply["enc-part"]["etype"] = session_key.enctype
    reply["enc-part"]["cipher"] = b"unused"
    return encoder.encode(reply)


@pytest.fixture
def service_reply():
    return _service_reply
