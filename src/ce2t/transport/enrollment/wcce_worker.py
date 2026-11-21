from __future__ import annotations

from contextlib import suppress
from typing import Any

from impacket.dcerpc.v5.dcomrt import DCOMANSWER, DCOMCALL, DCOMConnection
from impacket.dcerpc.v5.dtypes import DWORD, LPWSTR, NULL, ULONG
from impacket.dcerpc.v5.icpr import CERTTRANSBLOB
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY, DCERPCException
from impacket.uuid import string_to_bin, uuidtup_to_bin

from ce2t.transport.enrollment.icpr_worker import (
    attributes,
    blob,
    empty_blob,
    failure,
    outcome,
    run,
)
from ce2t.transport.rpc_worker import (
    account,
    error_text,
    kerberos_tickets,
    split_secret,
    use_kerberos,
)

DCERPCSessionError = DCERPCException  # Impacket response decoder uses this module symbol.
REQUEST_CLASS = string_to_bin("d99e6e74-fc88-11d0-b498-00a0c90312f3")  # CCertRequestD
REQUEST_INTERFACE = uuidtup_to_bin(("d99e6e70-fc88-11d0-b498-00a0c90312f3", "0.0"))


class Request(DCOMCALL):  # type: ignore[misc]
    # ICertRequestD::Request; unlike ICPR, the attributes travel as a string, not a blob.
    opnum = 3
    structure = (
        ("dwFlags", DWORD),
        ("pwszAuthority", LPWSTR),
        ("pdwRequestId", DWORD),
        ("pwszAttributes", LPWSTR),
        ("pctbRequest", CERTTRANSBLOB),
    )


class RequestResponse(DCOMANSWER):  # type: ignore[misc]
    structure = (
        ("pdwRequestId", DWORD),
        ("pdwDisposition", ULONG),
        ("pctbCertChain", CERTTRANSBLOB),
        ("pctbEncodedCert", CERTTRANSBLOB),
        ("pctbDispositionMessage", CERTTRANSBLOB),
        ("ErrorCode", ULONG),
    )


def request_certificate(payload: dict[str, Any]) -> dict[str, Any]:
    connection = None
    try:
        username, domain = account(payload)
        password, lmhash, nthash = split_secret(payload)
        connection = DCOMConnection(
            (payload.get("remote_name") or payload["address"])
            if payload["method"] == "kerberos" else payload["address"],
            username=username,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
            oxidResolver=False,
            authLevel=RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            remoteHost=payload["address"],
            doKerberos=use_kerberos(payload),
            kdcHost=payload.get("kdc_host") or None,
            **kerberos_tickets(payload),
        )
        remote = connection.CoCreateInstanceEx(REQUEST_CLASS, REQUEST_INTERFACE)
        remote.get_cinstance().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        request = Request()
        request["dwFlags"] = 0
        request["pwszAuthority"] = payload["ca_name"] + "\0"
        request["pdwRequestId"] = 0
        request["pwszAttributes"] = attributes(payload) + "\0"
        request["pctbRequest"] = blob(bytes.fromhex(payload["csr"]))
        return outcome(remote.request(request, REQUEST_INTERFACE, remote.get_iPid()))
    except Exception as exc:
        return failure(error_text("Certificate enrollment", exc))
    finally:
        if connection is not None:
            with suppress(Exception):
                connection.disconnect()


def retrieve_certificate(payload: dict[str, Any]) -> dict[str, Any]:
    """Poll an already-submitted request by id over WCCE; returns the cert once issued."""
    connection = None
    try:
        username, domain = account(payload)
        password, lmhash, nthash = split_secret(payload)
        connection = DCOMConnection(
            (payload.get("remote_name") or payload["address"])
            if payload["method"] == "kerberos" else payload["address"],
            username=username,
            password=password,
            domain=domain,
            lmhash=lmhash,
            nthash=nthash,
            oxidResolver=False,
            authLevel=RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            remoteHost=payload["address"],
            doKerberos=use_kerberos(payload),
            kdcHost=payload.get("kdc_host") or None,
            **kerberos_tickets(payload),
        )
        remote = connection.CoCreateInstanceEx(REQUEST_CLASS, REQUEST_INTERFACE)
        remote.get_cinstance().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)
        request = Request()
        request["dwFlags"] = 0
        request["pwszAuthority"] = payload["ca_name"] + "\0"
        request["pdwRequestId"] = int(payload["request_id"])
        # NULL, not an empty string: an empty attributes string is rejected on retrieval.
        request["pwszAttributes"] = NULL
        request["pctbRequest"] = empty_blob()
        return outcome(remote.request(request, REQUEST_INTERFACE, remote.get_iPid()))
    except Exception as exc:
        return failure(error_text("Certificate retrieval", exc))
    finally:
        if connection is not None:
            with suppress(Exception):
                connection.disconnect()


def dispatch(payload: dict[str, Any]) -> dict[str, Any]:
    """Route to request or retrieve by the payload's operation (request by default)."""
    if payload.get("operation") == "retrieve":
        return retrieve_certificate(payload)
    return request_certificate(payload)


if __name__ == "__main__":
    run(dispatch)
