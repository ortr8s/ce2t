"""Enrollment over a relayed NTLM authentication against a local fake certsrv site.

The relay forwards NTLM messages it never computes, so these tests use synthetic
NTLMSSP blobs: what is verified is the HTTP framing, the connection-oriented
authentication, the submitted form and how certsrv's response pages are read.
"""

import base64
import datetime
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from test_http_endpoint import challenge_message

from ce2t.exceptions import ConfigurationError, TransportError
from ce2t.models.certificate import Disposition
from ce2t.transport.relay.web_enrollment import WebEnrollment

NEGOTIATE = b"NTLMSSP\0\x01\0\0\0" + b"\0" * 20
# A well-formed challenge, so a client that parses it can be driven against this site.
CHALLENGE = challenge_message()
AUTHENTICATE = b"NTLMSSP\0\x03\0\0\0" + b"\x22" * 40

ISSUED_PAGE = (
    b"<html><body>Certificate Issued<br>"
    b'<a href="certnew.cer?ReqID=14&Enc=bin">Download certificate</a>'
    b"</body></html>"
)
PENDING_PAGE = (
    b"<html><body>Your certificate request has been received. "
    b'Your Request Id is 15. <a href="certpend.asp?reqid=15">check</a></body></html>'
)
DENIED_PAGE = (
    b"<html><body>Your certificate request was denied. Your Request Id is 16."
    b"</body></html>"
)


@pytest.fixture(scope="module")
def material():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "victim")])
    csr = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB-CA")]))
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return (
        csr.public_bytes(serialization.Encoding.DER),
        certificate.public_bytes(serialization.Encoding.DER),
    )


class FakeCertSrv:
    """A web enrollment site whose NTLM authentication is per connection, as IIS's is."""

    def __init__(self, certificate, *, offered=("Negotiate", "NTLM"), accept=True, page=None):
        self.offered, self.accept = offered, accept
        self.page = page if page is not None else ISSUED_PAGE
        self.certificate = certificate
        self.forms: list[dict[str, list[str]]] = []
        self.downloads: list[str] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            # One handler instance serves one connection, so this tracks NTLM per connection.
            authenticated = False

            def do_GET(self):  # noqa: N802 - http.server hook name
                if self.path.startswith("/certsrv/certnew.cer"):
                    fake.downloads.append(self.path)
                    if not self.authenticated:
                        return self._reply(401, fake.offered)
                    if fake.certificate is None:
                        return self._reply(200, body=b"<html>pending</html>")
                    return self._reply(200, body=fake.certificate)
                header = self.headers.get("Authorization")
                if not header:
                    return self._reply(401, fake.offered)
                scheme, _, token = header.partition(" ")
                data = base64.b64decode(token)
                if data[8:12] == b"\x01\0\0\0":
                    blob = base64.b64encode(CHALLENGE).decode()
                    return self._reply(401, (f"{scheme} {blob}",))
                if not fake.accept:
                    return self._reply(401, fake.offered)
                self.authenticated = True
                return self._reply(200)

            def do_POST(self):  # noqa: N802 - http.server hook name
                if not self.authenticated:
                    return self._reply(401, fake.offered)
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode()
                fake.forms.append(urllib.parse.parse_qs(body, keep_blank_values=True))
                return self._reply(200, body=fake.page)

            def _reply(self, status, offered=(), body=b""):
                self.send_response(status)
                for value in offered:
                    self.send_header("WWW-Authenticate", value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    @property
    def url(self):
        return f"http://ca01.example.test:{self.port}/certsrv/"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def certsrv(material):
    servers = []
    clients = []

    def start(**options):
        options.setdefault("certificate", material[1])
        server = FakeCertSrv(**options)
        servers.append(server)
        client = WebEnrollment(server.url, address="127.0.0.1")
        clients.append(client)
        return server, client

    yield start
    for client in clients:
        client.close()
    for server in servers:
        server.close()


def relay(client):
    """Drive the victim's half of the exchange with synthetic NTLM messages."""
    challenge = client.challenge(NEGOTIATE)
    client.complete(AUTHENTICATE)
    return challenge


def test_the_challenge_is_the_one_the_ca_returned(certsrv):
    _, client = certsrv()

    assert client.negotiate() in {"Negotiate", "NTLM"}
    assert client.challenge(NEGOTIATE) == CHALLENGE


def test_a_site_without_ntlm_is_refused_before_a_victim_is_spent(certsrv):
    _, client = certsrv(offered=("Basic",))

    with pytest.raises(TransportError, match="does not offer NTLM"):
        client.negotiate()


def test_a_rejected_authentication_names_channel_binding(certsrv):
    _, client = certsrv(accept=False)

    client.challenge(NEGOTIATE)
    with pytest.raises(TransportError, match="Extended Protection"):
        client.complete(AUTHENTICATE)


def test_completing_before_the_challenge_is_refused(certsrv):
    _, client = certsrv()

    with pytest.raises(TransportError, match="challenge must be requested"):
        client.complete(AUTHENTICATE)


def test_an_issued_request_returns_the_downloaded_certificate(certsrv, material):
    server, client = certsrv()
    csr, certificate = material
    relay(client)

    outcome = client.enroll(csr, "Machine")

    assert outcome.disposition is Disposition.ISSUED
    assert outcome.request_id == 14
    assert outcome.certificate == certificate
    assert server.downloads == ["/certsrv/certnew.cer?ReqID=14&Enc=bin"]


def test_the_submitted_form_carries_the_template_and_the_request(certsrv, material):
    server, client = certsrv()
    csr, _ = material
    relay(client)

    client.enroll(csr, "Machine", san="san:upn=administrator@lab.com")

    form = server.forms[0]
    assert form["Mode"] == ["newreq"]
    assert form["CertAttrib"] == ["CertificateTemplate:Machine\r\nsan:upn=administrator@lab.com"]
    assert form["CertRequest"][0].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert x509.load_pem_x509_csr(form["CertRequest"][0].encode()).public_bytes(
        serialization.Encoding.DER
    ) == csr


def test_a_pending_request_keeps_its_request_id(certsrv, material):
    server, client = certsrv(page=PENDING_PAGE)
    csr, _ = material
    relay(client)

    outcome = client.enroll(csr, "Machine")

    assert outcome.disposition is Disposition.PENDING
    assert outcome.request_id == 15
    assert outcome.certificate is None
    assert server.downloads == []


def test_a_denied_request_is_reported_as_denied(certsrv, material):
    _, client = certsrv(page=DENIED_PAGE)
    csr, _ = material
    relay(client)

    outcome = client.enroll(csr, "Machine")

    assert outcome.disposition is Disposition.DENIED
    assert outcome.request_id == 16


def test_an_undownloadable_certificate_is_not_reported_as_issued(certsrv, material):
    _, client = certsrv(certificate=None)
    csr, _ = material
    relay(client)

    outcome = client.enroll(csr, "Machine")

    assert outcome.disposition is Disposition.FAILED
    assert outcome.request_id == 14
    assert outcome.certificate is None
    assert outcome.errors


def test_an_unauthenticated_submission_is_refused(certsrv, material):
    _, client = certsrv()
    csr, _ = material

    with pytest.raises(TransportError, match="no longer authenticated"):
        client.enroll(csr, "Machine")


def test_a_malformed_request_is_refused_before_submission(certsrv):
    server, client = certsrv()
    relay(client)

    with pytest.raises(ConfigurationError, match="PKCS#10"):
        client.enroll(b"not a request", "Machine")
    assert server.forms == []


def test_a_ces_endpoint_names_the_unimplemented_protocol():
    with pytest.raises(ConfigurationError, match="WSTEP"):
        WebEnrollment("https://ca01.example.test/LAB-CA_CES_Kerberos/service.svc/CES")


def test_a_non_http_url_is_refused():
    with pytest.raises(ConfigurationError, match="not an HTTP"):
        WebEnrollment("ldap://ca01.example.test/certsrv/")
