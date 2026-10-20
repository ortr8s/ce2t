"""Kerberos request encoding and ticket decoding; no network or process access."""

from __future__ import annotations

import datetime

from impacket.krb5 import constants
from impacket.krb5.asn1 import (
    AD_IF_RELEVANT,
    AP_REQ,
    AS_REP,
    AS_REQ,
    TGS_REP,
    TGS_REQ,
    Authenticator,
    EncASRepPart,
    EncTicketPart,
    seq_set,
    seq_set_iter,
)
from impacket.krb5.asn1 import Ticket as TicketAsn1
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.types import KerberosTime, Principal, Ticket
from pyasn1.codec.der import decoder, encoder
from pyasn1.type.univ import noValue

from ce2t.models.constants import (
    KERBEROS_TICKET_LIFETIME_DAYS,
    KERBEROS_VERSION,
    KU_AS_REP_ENCPART,
    KU_TGS_AUTHENTICATOR,
    KU_TICKET_ENCPART,
    PKINIT_ENCTYPES,
)


def build_as_req(client: Principal, domain: str, nonce: int) -> tuple[AS_REQ, bytes]:
    server = Principal(f"krbtgt/{domain}", type=constants.PrincipalNameType.NT_PRINCIPAL.value)
    as_req = AS_REQ()
    as_req["pvno"] = KERBEROS_VERSION
    as_req["msg-type"] = int(constants.ApplicationTagNumbers.AS_REQ.value)
    # Build the body through the field so it carries AS-REQ's [4] tag for transmission.
    body = seq_set(as_req, "req-body")
    options = [
        constants.KDCOptions.forwardable.value,
        constants.KDCOptions.renewable.value,
        constants.KDCOptions.canonicalize.value,
    ]
    body["kdc-options"] = constants.encodeFlags(options)
    seq_set(body, "sname", server.components_to_asn1)
    seq_set(body, "cname", client.components_to_asn1)
    body["realm"] = domain
    till = datetime.datetime.now(datetime.UTC) + datetime.timedelta(
        days=KERBEROS_TICKET_LIFETIME_DAYS
    )
    body["till"] = KerberosTime.to_asn1(till)
    body["rtime"] = KerberosTime.to_asn1(till)
    body["nonce"] = nonce
    seq_set_iter(body, "etype", PKINIT_ENCTYPES)

    # The PA-PK-AS-REQ paChecksum covers the bare KDC-REQ-BODY; strip the [4] wrapper that the
    # field encoding adds, whose value is exactly that SEQUENCE.
    body_der = _der_value(encoder.encode(as_req["req-body"]))
    return as_req, body_der


def _der_value(tlv: bytes) -> bytes:
    """Return the value octets of a single DER TLV (the content inside the outer tag/length)."""
    index = 1
    first = tlv[index]
    index += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(tlv[index : index + count], "big")
        index += count
    else:
        length = first
    return tlv[index : index + length]


def set_pk_padata(as_req: AS_REQ, padata: bytes) -> None:
    as_req["padata"] = noValue
    as_req["padata"][0] = noValue
    as_req["padata"][0]["padata-type"] = int(
        constants.PreAuthenticationDataTypes.PA_PK_AS_REQ.value
    )
    as_req["padata"][0]["padata-value"] = padata


def pk_as_rep_value(as_rep: AS_REP) -> bytes:
    for entry in as_rep["padata"]:
        if int(entry["padata-type"]) == int(
            constants.PreAuthenticationDataTypes.PA_PK_AS_REP.value
        ):
            return bytes(entry["padata-value"])
    raise ValueError("The KDC did not return a PA-PK-AS-REP; PKINIT was not accepted")


def session_key(as_rep: AS_REP, reply_key: Key) -> Key:
    cipher = _enctype_table[reply_key.enctype]
    plain = cipher.decrypt(reply_key, KU_AS_REP_ENCPART, bytes(as_rep["enc-part"]["cipher"]))
    enc_part = decoder.decode(plain, asn1Spec=EncASRepPart())[0]
    return Key(int(enc_part["key"]["keytype"]), bytes(enc_part["key"]["keyvalue"]))


def build_u2u_tgs(tgt: bytes, session_key: Key, nonce: int) -> bytes:
    """Encode a self-ticket request using the identity issued by the KDC."""
    decoded = decoder.decode(tgt, asn1Spec=AS_REP())[0]
    client = Principal()
    client.from_asn1(decoded, "crealm", "cname")
    domain = str(decoded["crealm"])
    cipher = _enctype_table[session_key.enctype]
    ticket = Ticket()
    ticket.from_asn1(decoded["ticket"])

    authenticator = Authenticator()
    authenticator["authenticator-vno"] = KERBEROS_VERSION
    authenticator["crealm"] = domain
    seq_set(authenticator, "cname", client.components_to_asn1)
    now = datetime.datetime.now(datetime.UTC)
    authenticator["cusec"] = now.microsecond
    authenticator["ctime"] = KerberosTime.to_asn1(now)
    encrypted = cipher.encrypt(
        session_key, KU_TGS_AUTHENTICATOR, encoder.encode(authenticator), None
    )

    ap_req = AP_REQ()
    ap_req["pvno"] = KERBEROS_VERSION
    ap_req["msg-type"] = int(constants.ApplicationTagNumbers.AP_REQ.value)
    ap_req["ap-options"] = constants.encodeFlags([])
    seq_set(ap_req, "ticket", ticket.to_asn1)
    ap_req["authenticator"] = noValue
    ap_req["authenticator"]["etype"] = cipher.enctype
    ap_req["authenticator"]["cipher"] = encrypted

    tgs_req = TGS_REQ()
    tgs_req["pvno"] = KERBEROS_VERSION
    tgs_req["msg-type"] = int(constants.ApplicationTagNumbers.TGS_REQ.value)
    tgs_req["padata"] = noValue
    tgs_req["padata"][0] = noValue
    tgs_req["padata"][0]["padata-type"] = int(constants.PreAuthenticationDataTypes.PA_TGS_REQ.value)
    tgs_req["padata"][0]["padata-value"] = encoder.encode(ap_req)

    body = seq_set(tgs_req, "req-body")
    options = [
        constants.KDCOptions.forwardable.value,
        constants.KDCOptions.renewable.value,
        constants.KDCOptions.canonicalize.value,
        constants.KDCOptions.enc_tkt_in_skey.value,
    ]
    body["kdc-options"] = constants.encodeFlags(options)
    # sname is the client itself: the ticket is for the user, to the user.
    seq_set(body, "sname", client.components_to_asn1)
    body["realm"] = domain
    till = datetime.datetime.now(datetime.UTC) + datetime.timedelta(
        days=KERBEROS_TICKET_LIFETIME_DAYS
    )
    body["till"] = KerberosTime.to_asn1(till)
    body["nonce"] = nonce
    # Advertise the same list as the AS-REQ. A Windows KDC answers KDC_ERR_ETYPE_NOSUPP to a
    # TGS-REQ naming only the session key's enctype, even when that is the enctype it just
    # issued. The reply is still read with the session key, whatever etype is negotiated here.
    seq_set_iter(body, "etype", PKINIT_ENCTYPES)
    seq_set_iter(body, "additional-tickets", (ticket.to_asn1(TicketAsn1()),))

    return bytes(encoder.encode(tgs_req))


def pac_from_tgs(tgs: bytes, session_key: Key) -> bytes:
    """Decrypt a U2U service ticket with the TGT session key and locate its PAC."""
    cipher = _enctype_table[session_key.enctype]
    ticket = decoder.decode(tgs, asn1Spec=TGS_REP())[0]["ticket"]
    plain = cipher.decrypt(session_key, KU_TICKET_ENCPART, bytes(ticket["enc-part"]["cipher"]))
    enc_ticket = decoder.decode(plain, asn1Spec=EncTicketPart())[0]
    return _pac_from_ticket(enc_ticket)


def _pac_from_ticket(enc_ticket: EncTicketPart) -> bytes:
    for authorization in enc_ticket["authorization-data"]:
        if int(authorization["ad-type"]) != int(
            constants.AuthorizationDataType.AD_IF_RELEVANT.value
        ):
            continue
        relevant = decoder.decode(bytes(authorization["ad-data"]), asn1Spec=AD_IF_RELEVANT())[0]
        for element in relevant:
            if int(element["ad-type"]) == int(constants.AuthorizationDataType.AD_WIN2K_PAC.value):
                return bytes(element["ad-data"])
    raise ValueError("The service ticket carried no PAC")
