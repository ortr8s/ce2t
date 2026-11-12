"""MS-PAC credential buffer decryption and NDR decoding; no network access."""

from __future__ import annotations

from impacket.dcerpc.v5.rpcrt import TypeSerialization1
from impacket.krb5.crypto import Key, _enctype_table
from impacket.krb5.pac import (
    NTLM_SUPPLEMENTAL_CREDENTIAL,
    PAC_CREDENTIAL_DATA,
    PAC_CREDENTIAL_INFO,
    PAC_INFO_BUFFER,
    PACTYPE,
)

from ce2t.models.constants import (
    KU_PAC_CREDENTIAL,
    NDR_POINTER_SIZE,
    NT_HASH_SIZE,
    NTLM_NT_PASSWORD_PRESENT,
    PAC_CREDENTIAL_INFO_TYPE,
    PAC_HEADER_SIZE,
    PAC_INFO_BUFFER_SIZE,
)


def nthash_from_pac(pac_data: bytes, reply_key: Key) -> str:
    pac = PACTYPE(pac_data)
    entries = pac["Buffers"]
    for _ in range(pac["cBuffers"]):
        info = PAC_INFO_BUFFER(entries)
        entries = entries[PAC_INFO_BUFFER_SIZE:]
        if info["ulType"] != PAC_CREDENTIAL_INFO_TYPE:
            continue
        # Offset counts from the start of the PACTYPE; pac["Buffers"] already drops its 8-byte
        # header, so index into it with Offset - 8.
        start = info["Offset"] - PAC_HEADER_SIZE
        credential_info = PAC_CREDENTIAL_INFO(pac["Buffers"][start : start + info["cbBufferSize"]])
        cipher = _enctype_table[credential_info["EncryptionType"]]
        plain = cipher.decrypt(
            reply_key, KU_PAC_CREDENTIAL, bytes(credential_info["SerializedData"])
        )
        return nt_from_credential_data(plain)
    raise ValueError("The PAC held no PKINIT credential buffer; the KDC may not return NT hashes")


def nt_from_credential_data(data: bytes) -> str:
    # PAC_CREDENTIAL_DATA is NDR type-serialized: strip the TypeSerialization1 header and the
    # 4-byte referent of the top-level pointer before unmarshalling (MS-PAC 2.6.1).
    header = len(TypeSerialization1(data).getData()) + NDR_POINTER_SIZE
    credential_data = PAC_CREDENTIAL_DATA(data[header:])
    for credential in credential_data["Credentials"]:
        if credential["PackageName"] == "NTLM":
            ntlm = NTLM_SUPPLEMENTAL_CREDENTIAL(b"".join(credential["Credentials"]))
            nt_password = bytes(ntlm["NtPassword"])
            if not ntlm["Flags"] & NTLM_NT_PASSWORD_PRESENT or nt_password == bytes(NT_HASH_SIZE):
                raise ValueError("The NTLM package carried no NT hash")
            return nt_password.hex()
    raise ValueError("The credential buffer held no NTLM package")
