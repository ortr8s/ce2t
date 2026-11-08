"""NTLM relay conditions of one AD CS HTTP(S) enrollment URL (ESC8), probed in a worker."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import socket
import ssl
import subprocess
import sys
from binascii import unhexlify
from dataclasses import asdict, dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from impacket import ntlm

from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.rpc_worker import account, error_text, split_secret

SOCKET_TIMEOUT = 10
WORKER_TIMEOUT = 60


class _InconclusiveAuthentication(ValueError):
    def __init__(self, status: int) -> None:
        self.status = status
        super().__init__("Inconclusive HTTP authentication response")


@dataclass(frozen=True, slots=True)
class EndpointObservation:
    present: bool | None = None
    reachable: bool | None = None
    ntlm_enabled: bool | None = None
    extended_protection: bool | None = None
    errors: tuple[str, ...] = ()


class HTTPEndpointProber:
    def observe(
        self,
        url: str,
        domain: str,
        credentials: CredentialMaterial,
        *,
        address: str = "",
        ca_file: str = "",
        timeout: float = WORKER_TIMEOUT,
    ) -> EndpointObservation:
        payload = json.dumps(
            {
                "url": url,
                "address": address,
                "ca_file": ca_file,
                "domain": domain,
                "username": credentials.username,
                "secret": credentials.secret,
                "method": credentials.method.value,
            }
        )
        try:
            # Fixed interpreter and module; the secret travels on stdin only.
            result = subprocess.run(  # noqa: S603
                [sys.executable, "-m", "ce2t.transport.http_endpoint"],
                input=payload,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode:
                return EndpointObservation(errors=("HTTP probe worker failed; details redacted",))
            return _observation(json.loads(result.stdout))
        except subprocess.TimeoutExpired:
            return EndpointObservation(errors=("HTTP probe timed out",))
        except (OSError, ValueError, TypeError, KeyError):
            return EndpointObservation(errors=("HTTP probe response unavailable or malformed",))


def probe(payload: dict[str, str]) -> EndpointObservation:
    url = urlsplit(payload["url"])
    https = url.scheme.casefold() == "https"
    host = url.hostname or ""
    port = url.port or (443 if https else 80)
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    address = payload.get("address") or host
    try:
        session = _Session(address, host, port, https, payload.get("ca_file", ""))
    except ConnectionRefusedError:
        return EndpointObservation(reachable=False)
    except (OSError, ValueError) as exc:
        return EndpointObservation(errors=(error_text("HTTP connection", exc),))
    observation = EndpointObservation()
    try:
        status, offered = session.get(path)
        observation = EndpointObservation(
            present=None if 300 <= status < 400 or status >= 500 else status != 404,
            reachable=True,
        )
        if status not in {200, 401, 404}:
            return replace(
                observation, errors=(f"Initial HTTP response is inconclusive: {status}",)
            )
        scheme = _ntlm_scheme(offered) if status == 401 else None
        if scheme is None:
            # A missing page, anonymous response or an explicit offer of other auth schemes.
            if status == 401 and not offered:
                return replace(observation, errors=("HTTP 401 did not offer an auth scheme",))
            return replace(observation, ntlm_enabled=False)
        type1 = ntlm.getNTLMSSPType1("", "", False)
        status, offered = session.get(path, _authorization(scheme, type1.getData()))
        challenge = _challenge(scheme, offered) if status == 401 else None
        if challenge is None:
            return replace(
                observation,
                errors=(f"NTLM challenge unavailable after Type 1: HTTP {status}",),
            )
        observation = replace(observation, ntlm_enabled=True)
        # Never authenticate over plain HTTP; channel binding only exists on TLS.
        if not https or not payload.get("secret"):
            return observation
        if _authenticates(session, path, scheme, type1, challenge, payload, b""):
            return replace(observation, extended_protection=False)
        session.close()
        session = _Session(address, host, port, https, payload.get("ca_file", ""))
        status, offered = session.get(path, _authorization(scheme, type1.getData()))
        challenge = _challenge(scheme, offered) if status == 401 else None
        if challenge is None:
            return replace(
                observation,
                errors=(f"Bound NTLM challenge unavailable after Type 1: HTTP {status}",),
            )
        binding = channel_binding(session.certificate)
        if _authenticates(
            session, path, scheme, type1, challenge, payload, binding
        ):
            return replace(observation, extended_protection=True)
        return replace(
            observation,
            errors=("NTLM authentication failed with and without channel binding",),
        )
    except _InconclusiveAuthentication as exc:
        return replace(
            observation,
            errors=(f"NTLM authentication returned inconclusive HTTP status {exc.status}",),
        )
    except (OSError, ValueError, KeyError, http.client.HTTPException) as exc:
        return replace(observation, errors=(error_text("HTTP probe", exc),))
    finally:
        session.close()


def channel_binding(certificate: bytes) -> bytes:
    """MD5 of the gss_channel_bindings_struct carrying RFC 5929 tls-server-end-point."""
    algorithm = x509.load_der_x509_certificate(certificate).signature_hash_algorithm
    name = algorithm.name if algorithm is not None else "sha256"
    if name in {"md5", "sha1"}:
        name = "sha256"
    application = b"tls-server-end-point:" + hashlib.new(name, certificate).digest()
    structure = b"\0" * 16 + len(application).to_bytes(4, "little") + application
    return hashlib.md5(structure, usedforsecurity=False).digest()


class _Session:
    """One keep-alive connection; NTLM authenticates the connection, not a request."""

    def __init__(
        self, address: str, host: str, port: int, https: bool, ca_file: str = ""
    ) -> None:
        sock = socket.create_connection((address, port), timeout=SOCKET_TIMEOUT)
        self.certificate = b""
        if https:
            try:
                context = ssl.create_default_context(cafile=ca_file or None)
                sock = context.wrap_socket(sock, server_hostname=host)
                self.certificate = sock.getpeercert(binary_form=True) or b""
            except (OSError, ValueError):
                sock.close()
                raise
        self._host = host if port in {80, 443} else f"{host}:{port}"
        self._connection = http.client.HTTPConnection(host, port, timeout=SOCKET_TIMEOUT)
        # A closed NTLM connection invalidates its challenge. Never let HTTPConnection
        # silently reconnect without TLS or the configured address override.
        self._connection.auto_open = 0
        self._connection.sock = sock

    def get(self, path: str, authorization: str = "") -> tuple[int, list[str]]:
        connection = self._connection
        connection.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", self._host)
        if authorization:
            connection.putheader("Authorization", authorization)
        connection.endheaders()
        response = connection.getresponse()
        response.read()
        return response.status, response.headers.get_all("WWW-Authenticate") or []

    def close(self) -> None:
        self._connection.close()


def _ntlm_scheme(offered: list[str]) -> str | None:
    names = {value.split(maxsplit=1)[0].casefold() for value in offered if value.strip()}
    if "ntlm" in names:
        return "NTLM"
    # IIS accepts a raw NTLMSSP token in the Negotiate scheme.
    return "Negotiate" if "negotiate" in names else None


def _authorization(scheme: str, token: bytes) -> str:
    return f"{scheme} {base64.b64encode(token).decode()}"


def _challenge(scheme: str, offered: list[str]) -> bytes | None:
    for value in offered:
        name, _, token = value.strip().partition(" ")
        if name.casefold() != scheme.casefold() or not token.strip():
            continue
        data = base64.b64decode(token.strip())
        if data.startswith(b"NTLMSSP\0") and data[8:12] == b"\x02\0\0\0":
            return data
    return None


def _authenticates(
    session: _Session,
    path: str,
    scheme: str,
    type1: Any,
    challenge: bytes,
    payload: dict[str, str],
    binding: bytes,
) -> bool:
    username, domain = account(payload)
    password, lmhash, nthash = split_secret(payload)
    type3, _ = ntlm.getNTLMSSPType3(
        type1,
        challenge,
        username,
        password,
        domain,
        unhexlify(lmhash) if lmhash else "",
        unhexlify(nthash) if nthash else "",
        channel_binding_value=binding,
        service="HTTP",
    )
    status, _ = session.get(path, _authorization(scheme, type3.getData()))
    if status == 401:
        return False
    if 200 <= status < 300:
        return True
    raise _InconclusiveAuthentication(status)


def _observation(value: Any) -> EndpointObservation:
    if not isinstance(value, dict):
        raise ValueError("Expected an endpoint observation object")
    flags = {
        name: value.get(name)
        for name in ("present", "reachable", "ntlm_enabled", "extended_protection")
    }
    if any(item is not None and not isinstance(item, bool) for item in flags.values()):
        raise ValueError("Invalid endpoint observation flag")
    return EndpointObservation(**flags, errors=tuple(str(item) for item in value.get("errors", ())))


def main() -> None:
    """Worker entry point: JSON payload on stdin, redacted observation JSON on stdout."""
    logging.disable(logging.CRITICAL)
    try:
        observation = probe(json.load(sys.stdin))
    except Exception:
        observation = EndpointObservation(errors=("HTTP probe worker failed; details redacted",))
    print(json.dumps(asdict(observation)))


if __name__ == "__main__":
    main()
