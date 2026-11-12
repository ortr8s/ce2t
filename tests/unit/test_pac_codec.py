"""Offline PAC credential decoding and integrity checks."""

from __future__ import annotations

import pytest
from impacket.krb5.crypto import InvalidChecksum, Key
from impacket.krb5.pac import (
    PAC_INFO_BUFFER,
    PACTYPE,
)

from ce2t.codecs import pac as pac_codec
from ce2t.models.constants import NTLM_NT_PASSWORD_PRESENT, PAC_INFO_BUFFER_SIZE

_NT = "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_credential_data_is_parsed_after_the_ndr_serialization_header(credential_plaintext) -> None:
    assert pac_codec.nt_from_credential_data(credential_plaintext(_NT)) == _NT


@pytest.mark.parametrize(
    ("nt_hash", "flags"),
    [
        ("00" * 16, NTLM_NT_PASSWORD_PRESENT),  # the N bit is set but the field is empty
        (_NT, 0),  # a real-looking hash the KDC did not mark as present
    ],
)
def test_an_absent_nt_hash_is_refused_rather_than_reported_as_zeros(
    nt_hash: str, flags: int, credential_plaintext
) -> None:
    with pytest.raises(ValueError, match="no NT hash"):
        pac_codec.nt_from_credential_data(credential_plaintext(nt_hash, flags))


def test_nthash_from_pac_locates_decrypts_and_extracts_the_hash(
    credential_plaintext, pac_with_credential
) -> None:
    key = Key(18, b"\x22" * 32)  # aes256
    pac_data = pac_with_credential(credential_plaintext(_NT), key)
    assert pac_codec.nthash_from_pac(pac_data, key) == _NT


def test_nthash_from_pac_without_a_credential_buffer_is_reported() -> None:
    # A PAC whose only buffer is some other type (logon info) carries no NT hash.
    entry = PAC_INFO_BUFFER()
    entry["ulType"] = 1  # PAC_LOGON_INFO, not the credential buffer
    entry["cbBufferSize"] = 8
    entry["Offset"] = 8 + PAC_INFO_BUFFER_SIZE
    pac = PACTYPE()
    pac["cBuffers"] = 1
    pac["Version"] = 0
    pac["Buffers"] = entry.getData() + b"\x00" * 8
    with pytest.raises(ValueError, match="no PKINIT credential buffer"):
        pac_codec.nthash_from_pac(pac.getData(), Key(18, b"\x22" * 32))


def test_pac_credentials_reject_an_incorrect_as_reply_key(
    credential_plaintext, pac_with_credential
) -> None:
    key = Key(18, b"\x22" * 32)
    pac = pac_with_credential(credential_plaintext(_NT), key)
    with pytest.raises(InvalidChecksum):
        pac_codec.nthash_from_pac(pac, Key(18, b"\x33" * 32))
