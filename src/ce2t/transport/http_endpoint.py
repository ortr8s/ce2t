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
        timeout: float = WORKER_TIMEOUT,
    ) -> EndpointObservation:
        payload = json.dumps(
            {
                "url": url,
                "address": address,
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
        session = Session(address, host, port, https)
    except ConnectionRefusedError:
        return EndpointObservation(reachable=False)
    except (OSError, ValueError) as exc:
        return EndpointObservation(errors=(error_text("HTTP connection", exc),))
    observation = EndpointObservation()
    try:
        status, offered = session.get(path)
        observation = EndpointObservation(present=status != 404, reachable=True)
        scheme = ntlm_scheme(offered) if status == 401 else None
        if scheme is None:
            # Not installed (404), anonymous, redirected or Require SSL (403): no NTLM to relay.
            return replace(observation, ntlm_enabled=False)
        type1 = ntlm.getNTLMSSPType1("", "", False)
        status, offered = session.get(path, authorization(scheme, type1.getData()))
        challenge = challenge_token(scheme, offered) if status == 401 else None
        observation = replace(observation, ntlm_enabled=challenge is not None)
        # Never authenticate over plain HTTP; channel binding only exists on TLS. A Kerberos
        # session holds no NTLM material, so the authenticated confirmation is skipped and only
        # the anonymous ntlm_enabled signal is reported.
        if (
            challenge is None
            or not https
            or payload["method"] == "kerberos"
            or not payload.get("secret")
        ):
            return observation
        accepted = _authenticates(session, path, scheme, type1, challenge, payload, b"")
        if accepted:
            return replace(observation, extended_protection=False)
        if accepted is None:
            return replace(
                observation, errors=("NTLM authentication got an inconclusive server error",)
            )
        session.close()
        session = Session(address, host, port, https)
        status, offered = session.get(path, authorization(scheme, type1.getData()))
        challenge = challenge_token(scheme, offered) if status == 401 else None
        binding = channel_binding(session.certificate)
        if challenge is not None and _authenticates(
            session, path, scheme, type1, challenge, payload, binding
        ):
            return replace(observation, extended_protection=True)
        return replace(
            observation,
            errors=("NTLM authentication failed with and without channel binding",),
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


class Session:
    """One keep-alive connection; NTLM authenticates the connection, not a request."""

    def __init__(self, address: str, host: str, port: int, https: bool) -> None:
        sock = socket.create_connection((address, port), timeout=SOCKET_TIMEOUT)
        self.certificate = b""
        if https:
            context = ssl.create_default_context()
            # Channel binding needs the presented certificate, not trust in it.
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
            self.certificate = sock.getpeercert(binary_form=True) or b""
        self._host = host if port in {80, 443} else f"{host}:{port}"
        self._connection = http.client.HTTPConnection(host, port, timeout=SOCKET_TIMEOUT)
        self._connection.sock = sock

    def get(self, path: str, authorization: str = "") -> tuple[int, list[str]]:
        status, offered, _ = self.request("GET", path, authorization=authorization)
        return status, offered

    def request(
        self,
        method: str,
        path: str,
        *,
        authorization: str = "",
        body: bytes = b"",
        content_type: str = "",
    ) -> tuple[int, list[str], bytes]:
        """Send one request on this connection and return status, offers and body."""
        connection = self._connection
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", self._host)
        if authorization:
            connection.putheader("Authorization", authorization)
        if body:
            connection.putheader("Content-Length", str(len(body)))
            if content_type:
                connection.putheader("Content-Type", content_type)
        connection.endheaders(body or None)
        response = connection.getresponse()
        # The body is always read: an undrained response leaves the connection unusable,
        # and NTLM authenticates this connection rather than a single request.
        content = response.read()
        return response.status, response.headers.get_all("WWW-Authenticate") or [], content

    def close(self) -> None:
        self._connection.close()


def ntlm_scheme(offered: list[str]) -> str | None:
    names = {value.split(maxsplit=1)[0].casefold() for value in offered if value.strip()}
    if "ntlm" in names:
        return "NTLM"
    # IIS accepts a raw NTLMSSP token in the Negotiate scheme.
    return "Negotiate" if "negotiate" in names else None


def authorization(scheme: str, token: bytes) -> str:
    return f"{scheme} {base64.b64encode(token).decode()}"


def challenge_token(scheme: str, offered: list[str]) -> bytes | None:
    for value in offered:
        name, _, token = value.strip().partition(" ")
        if name.casefold() != scheme.casefold() or not token.strip():
            continue
        data = base64.b64decode(token.strip())
        if data.startswith(b"NTLMSSP\0") and data[8:12] == b"\x02\0\0\0":
            return data
    return None


def _authenticates(
    session: Session,
    path: str,
    scheme: str,
    type1: Any,
    challenge: bytes,
    payload: dict[str, str],
    binding: bytes,
) -> bool | None:
    """None when the reply (a 5xx) does not show whether authentication was accepted."""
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
    status, _ = session.get(path, authorization(scheme, type3.getData()))
    return None if status >= 500 else status != 401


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
