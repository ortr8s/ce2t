from __future__ import annotations

import json
import logging
import os
import sys
from collections.abc import Callable
from typing import Any

from impacket import nt_errors
from impacket.dcerpc.v5 import transport
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_GSS_NEGOTIATE, RPC_C_AUTHN_LEVEL_PKT_PRIVACY

from ce2t.models.ca_policy import CAServicePolicy, policy_to_dict

REGISTRY_PIPE_UNAVAILABLE = frozenset({
    nt_errors.STATUS_OBJECT_NAME_NOT_FOUND,
    nt_errors.STATUS_OBJECT_PATH_NOT_FOUND,
    nt_errors.STATUS_PIPE_NOT_AVAILABLE,
})


def error_code(exc: Exception) -> int | None:
    # Impacket DCE/RPC uses error_code; SMB SessionError uses error/getErrorCode.
    for attribute in ("error_code", "error"):
        code = getattr(exc, attribute, None)
        if isinstance(code, int):
            return code & 0xFFFFFFFF
    return None


def error_text(operation: str, exc: Exception) -> str:
    # Never stringify protocol exceptions: they may carry authentication material.
    code = error_code(exc)
    suffix = f", status 0x{code & 0xFFFFFFFF:08x}" if isinstance(code, int) else ""
    return f"{operation} unavailable ({type(exc).__name__}{suffix})"


def split_secret(payload: dict[str, str]) -> tuple[str, str, str]:
    """Return (password, lmhash, nthash) for the payload's authentication method.

    For Kerberos the payload secret is a ccache path, not a credential, so all three are empty:
    the ticket is loaded from the cache instead (see use_kerberos).
    """
    password, lmhash, nthash = payload["secret"], "", ""
    if payload["method"] == "ntlm_hash":
        lmhash, separator, nthash = password.partition(":")
        if not separator:
            nthash, lmhash = lmhash, ""
        password = ""
    elif payload["method"] == "kerberos":
        password = ""
    return password, lmhash, nthash


def use_kerberos(payload: dict[str, str]) -> bool:
    """Point KRB5CCNAME at the payload's ccache when Kerberos is selected; return the flag."""
    if payload["method"] != "kerberos":
        return False
    os.environ["KRB5CCNAME"] = payload["secret"]
    return True


def account(payload: dict[str, str]) -> tuple[str, str]:
    """Return (username, domain); a UPN local part need not equal sAMAccountName."""
    username = payload["username"].strip()
    return username, "" if "@" in username else payload["domain"]


def smb_rpc(payload: dict[str, str], pipe: str) -> tuple[Any, Any]:
    """Return an SMB named-pipe RPC transport and its packet-privacy DCE/RPC handle."""
    username, domain = account(payload)
    password, lmhash, nthash = split_secret(payload)
    rpc_transport = transport.SMBTransport(
        remoteName=payload.get("remote_name") or payload["address"],
        remote_host=payload["address"],
        dstport=445,
        filename=pipe,
        username=username,
        password=password,
        domain=domain,
        lmhash=lmhash,
        nthash=nthash,
    )
    rpc_transport.set_connect_timeout(10)
    dce = rpc_transport.get_dce_rpc()
    if use_kerberos(payload):
        rpc_transport.set_kerberos(True, kdcHost=payload.get("kdc_host") or None)
        dce.set_auth_type(RPC_C_AUTHN_GSS_NEGOTIATE)
    dce.set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
    return rpc_transport, dce


def run_worker(operation: Callable[[dict[str, str]], CAServicePolicy], failure: str) -> None:
    """Worker entry point: JSON payload on stdin, redacted policy JSON on stdout."""
    logging.disable(logging.CRITICAL)
    try:
        print(json.dumps(policy_to_dict(operation(json.load(sys.stdin)))))
    except Exception:
        print(json.dumps(policy_to_dict(CAServicePolicy(errors=(failure,)))))
