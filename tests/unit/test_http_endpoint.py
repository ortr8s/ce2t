import base64
import datetime
import hashlib
import json
import socket
import ssl
import struct
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from impacket import ntlm

from ce2t.transport import http_endpoint
from ce2t.transport.auth import CredentialMaterial
from ce2t.transport.http_endpoint import EndpointObservation, HTTPEndpointProber, probe

DEFAULT_OFFER = ("Negotiate", "NTLM")


def challenge_message() -> bytes:
    pairs = ntlm.AV_PAIRS()
    pairs[ntlm.NTLMSSP_AV_HOSTNAME] = "CA01".encode("utf-16le")
    pairs[ntlm.NTLMSSP_AV_DNS_HOSTNAME] = "ca01.example.test".encode("utf-16le")
    pairs[ntlm.NTLMSSP_AV_DOMAINNAME] = "EXAMPLE".encode("utf-16le")
    pairs[ntlm.NTLMSSP_AV_DNS_DOMAINNAME] = "example.test".encode("utf-16le")
    pairs[ntlm.NTLMSSP_AV_TIME] = struct.pack("<q", 0)
    domain = "EXAMPLE".encode("utf-16le")
    message = ntlm.NTLMAuthChallenge()
    message["flags"] = (
        ntlm.NTLMSSP_NEGOTIATE_NTLM
        | ntlm.NTLMSSP_NEGOTIATE_UNICODE
        | ntlm.NTLMSSP_NEGOTIATE_TARGET_INFO
        | ntlm.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    )
    message["domain_len"] = message["domain_max_len"] = len(domain)
    message["domain_offset"] = 40 + 16
    message["challenge"] = b"\x11" * 8
    message["domain_name"] = domain
    message["TargetInfoFields_len"] = message["TargetInfoFields_max_len"] = len(pairs)
    message["TargetInfoFields"] = pairs
    message["TargetInfoFields_offset"] = 40 + 16 + len(domain)
    message["Version"] = b"\xff" * 8
    message["VersionLen"] = 8
    return message.getData()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca01.example.test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("ca01.example.test")]), False)
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("tls")
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    # RFC 5929 tls-server-end-point inside a gss_channel_bindings_struct (MS-NLMP 3.1.5.2.2).
    application = b"tls-server-end-point:" + hashlib.sha256(der).digest()
    binding = hashlib.md5(
        b"\0" * 16 + struct.pack("<I", len(application)) + application, usedforsecurity=False
    ).digest()
    return folder, binding


class FakeIIS:
    """Windows-authentication site: 401 offers, NTLM CHALLENGE, and optional EPA."""

    def __init__(
        self, certificate=None, *, offered=DEFAULT_OFFER, epa=False, status=None, accept=True,
        auth_status=None, close_challenge=False, challenge_status=None,
    ):
        self.offered, self.epa, self.status, self.accept = offered, epa, status, accept
        self.binding = certificate[1] if certificate else b""
        self.ca_file = str(certificate[0] / "cert.pem") if certificate else ""
        self.challenge_requests = 0
        self.authenticate_messages: list[bytes] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):  # noqa: N802 - http.server hook name
                header = self.headers.get("Authorization")
                if fake.status:
                    return self._reply(fake.status)
                if not header:
                    return self._reply(401, fake.offered)
                scheme, _, token = header.partition(" ")
                data = base64.b64decode(token)
                if data[8:12] == b"\x01\0\0\0":
                    fake.challenge_requests += 1
                    if challenge_status is not None:
                        return self._reply(challenge_status)
                    challenge = base64.b64encode(challenge_message()).decode()
                    return self._reply(401, (f"{scheme} {challenge}",), close=close_challenge)
                fake.authenticate_messages.append(data)
                if auth_status is not None:
                    return self._reply(auth_status)
                bound = fake.binding in data
                accepted = fake.accept and (bound or not fake.epa)
                return self._reply(200 if accepted else 401, () if accepted else fake.offered)

            def _reply(self, status, offered=(), *, close=False):
                self.send_response(status)
                for value in offered:
                    self.send_header("WWW-Authenticate", value)
                self.send_header("Content-Length", "0")
                if close:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate[0] / "cert.pem", certificate[0] / "key.pem")
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    def payload(self, scheme, **changes):
        return {
            "url": f"{scheme}://ca01.example.test:{self.port}/certsrv/",
            "address": "127.0.0.1",
            "domain": "example.test",
            "username": "operator",
            "secret": "private-test-secret",
            "method": "password",
            "ca_file": self.ca_file,
            **changes,
        }

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def iis(certificate):
    servers = []

    def start(tls=True, **options):
        server = FakeIIS(certificate if tls else None, **options)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def test_https_without_epa_accepts_unbound_ntlm(iis, certificate):
    server = iis()

    result = probe(server.payload("https"))

    assert result == EndpointObservation(
        present=True, reachable=True, ntlm_enabled=True, extended_protection=False
    )
    assert len(server.authenticate_messages) == 1
    assert certificate[1] not in server.authenticate_messages[0]


def test_https_with_required_epa_accepts_only_bound_ntlm(iis, certificate):
    server = iis(epa=True)

    result = probe(server.payload("https"))

    assert result.ntlm_enabled is True
    assert result.extended_protection is True
    unbound, bound = server.authenticate_messages
    assert certificate[1] not in unbound
    assert certificate[1] in bound


def test_ntlm_hash_credentials_authenticate(iis):
    server = iis()
    payload = server.payload("https", method="ntlm_hash", secret="a" * 32 + ":" + "b" * 32)

    assert probe(payload).extended_protection is False


def test_plain_http_never_sends_credentials(iis):
    server = iis(tls=False)

    result = probe(server.payload("http"))

    assert result == EndpointObservation(present=True, reachable=True, ntlm_enabled=True)
    assert server.authenticate_messages == []


def test_negotiate_only_site_still_negotiates_ntlm(iis):
    server = iis(offered=("Negotiate",))

    assert probe(server.payload("https")).ntlm_enabled is True


def test_failed_authentication_both_ways_leaves_epa_unknown(iis):
    server = iis(accept=False)

    result = probe(server.payload("https"))

    assert result.ntlm_enabled is True
    assert result.extended_protection is None
    assert result.errors == ("NTLM authentication failed with and without channel binding",)


def test_no_secret_stops_after_ntlm_negotiation(iis):
    server = iis()

    result = probe(server.payload("https", secret=""))

    assert result.ntlm_enabled is True
    assert result.extended_protection is None
    assert server.authenticate_messages == []


@pytest.mark.parametrize(
    ("options", "present"),
    [
        ({"status": 404}, False),
        ({"status": 200}, True),
        ({"offered": ("Basic realm=x",)}, True),
    ],
)
def test_sites_without_ntlm_are_not_relay_targets(iis, options, present):
    server = iis(**options)

    result = probe(server.payload("https"))

    assert result == EndpointObservation(present=present, reachable=True, ntlm_enabled=False)


def test_refused_connection_is_unreachable():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()

    result = probe(
        {
            "url": f"http://ca01.example.test:{port}/certsrv/",
            "address": "127.0.0.1",
            "domain": "",
            "username": "",
            "secret": "",
            "method": "password",
        }
    )

    assert result == EndpointObservation(reachable=False)


@pytest.mark.parametrize("status", [301, 302, 403, 500, 502, 503])
def test_http_errors_and_redirects_do_not_confirm_authentication(iis, status):
    server = iis(auth_status=status)

    result = probe(server.payload("https"))

    assert result.ntlm_enabled is True
    assert result.extended_protection is None
    assert str(status) in " ".join(result.errors)
    assert len(server.authenticate_messages) == 1


@pytest.mark.parametrize("status", [301, 403, 500, 502, 503])
def test_initial_error_does_not_mean_ntlm_is_disabled(iis, status):
    server = iis(status=status)

    result = probe(server.payload("https"))

    assert result.reachable is True
    assert result.ntlm_enabled is None
    assert result.extended_protection is None
    assert str(status) in " ".join(result.errors)
    assert not server.authenticate_messages


def test_failed_challenge_does_not_mean_ntlm_is_disabled(iis):
    server = iis(challenge_status=503)

    result = probe(server.payload("https"))

    assert result.ntlm_enabled is None
    assert "503" in " ".join(result.errors)
    assert not server.authenticate_messages


@pytest.mark.parametrize("invalid_trust", ["untrusted", "wrong-host"])
def test_tls_must_authenticate_the_server_before_ntlm(iis, invalid_trust):
    server = iis()
    changes = {"ca_file": ""} if invalid_trust == "untrusted" else {
        "url": f"https://wrong.example.test:{server.port}/certsrv/",
    }

    result = probe(server.payload("https", **changes))

    assert result.errors
    assert result.extended_protection is None
    assert not server.authenticate_messages
    assert server.challenge_requests == 0


def test_closed_ntlm_connection_never_reconnects_in_plaintext(iis, monkeypatch):
    server = iis(close_challenge=True)
    connections = []
    connect = socket.create_connection

    def track_connection(*args, **kwargs):
        connections.append(args[0])
        return connect(*args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", track_connection)

    result = probe(server.payload("https"))

    assert result.extended_protection is None
    assert result.errors
    assert connections == [("127.0.0.1", server.port)]
    assert not server.authenticate_messages


def test_prober_passes_secret_on_stdin_and_maps_failures(monkeypatch):
    credential = CredentialMaterial("operator", "private-test-value")
    replies = iter(
        [
            subprocess.CompletedProcess([], 0, json.dumps({"reachable": True, "errors": []}), ""),
            subprocess.CompletedProcess([], 1, "", "private-test-value"),
            subprocess.CompletedProcess([], 0, json.dumps({"reachable": "yes"}), ""),
            subprocess.TimeoutExpired([], 60),
        ]
    )

    def run(argv, **kwargs):
        assert credential.secret not in " ".join(argv)
        assert json.loads(kwargs["input"])["secret"] == credential.secret
        assert json.loads(kwargs["input"])["ca_file"] == "/test/ca.pem"
        assert argv[-1] == "ce2t.transport.http_endpoint"
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(subprocess, "run", run)
    prober = HTTPEndpointProber()
    results = [prober.observe(
        "https://ca/certsrv/", "example.test", credential, ca_file="/test/ca.pem"
    ) for _ in range(4)]

    assert results[0] == EndpointObservation(reachable=True)
    assert results[1].errors == ("HTTP probe worker failed; details redacted",)
    assert results[2].errors == ("HTTP probe response unavailable or malformed",)
    assert results[3].errors == ("HTTP probe timed out",)
    assert "private-test-value" not in repr(results)


def test_worker_failure_is_redacted(monkeypatch, capsys):
    def explode(payload):
        raise RuntimeError(payload["secret"])

    monkeypatch.setattr(http_endpoint, "probe", explode)
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(json.dumps({"secret": "s3cr3t"})))

    http_endpoint.main()

    output = capsys.readouterr().out
    assert "s3cr3t" not in output
    assert json.loads(output)["errors"] == ["HTTP probe worker failed; details redacted"]
