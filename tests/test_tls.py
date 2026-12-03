"""Use only ephemeral loopback TLS and generated fixture keys."""
from datetime import datetime, timedelta, timezone
import socket
import ssl
import tempfile
from pathlib import Path
from threading import Thread
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from client_certificates_ha.pki import Store

CA_PASSWORD = "fixture-ca-test-only"
P12_PASSWORD = "fixture-bundle-test-only"


def write_pair(directory, name, key, certificate):
    private = directory / (name + ".key")
    public = directory / (name + ".pem")
    private.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    public.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return public, private


class TestMutualTLS(unittest.TestCase):
    def test_only_trusted_clients_and_renewal_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            authority = Store(directory / "primary")
            with patch("client_certificates_ha.pki._now", return_value=datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=3)):
                authority.initialize(CA_PASSWORD)
                expired = authority.issue("Test expired device", CA_PASSWORD, P12_PASSWORD, days=1)
            other = Store(directory / "other")
            other.initialize(CA_PASSWORD)
            issuer = directory / "public-trust.pem"
            issuer.write_bytes(authority.ca_pem())
            server_key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
            now = datetime.now(timezone.utc)
            server_certificate = (
                x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(server_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(server_key, hashes.SHA256())
            )
            server_cert, server_private = write_pair(directory, "server", server_key, server_certificate)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(server_cert, server_private)
            server.load_verify_locations(issuer)
            server.verify_mode = ssl.CERT_REQUIRED

            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.settimeout(5)
                address = listener.getsockname()
                renewals = [authority.issue("Test device", CA_PASSWORD, P12_PASSWORD) for _ in range(2)]
                cases = [(bundle, True) for bundle in renewals] + [
                    (other.issue("Test device", CA_PASSWORD, P12_PASSWORD), False),
                    (expired, False), (None, False),
                ]
                for index, (bundle, expected) in enumerate(cases):
                    client = ssl.create_default_context(cafile=str(server_cert))
                    if bundle is not None:
                        key, certificate, _ = pkcs12.load_key_and_certificates(
                            bundle, P12_PASSWORD.encode(),
                        )
                        cert, private = write_pair(directory, str(index), key, certificate)
                        client.load_cert_chain(cert, private)

                    accepted = []

                    def receive():
                        with listener.accept()[0] as raw:
                            raw.settimeout(5)
                            try:
                                with server.wrap_socket(raw, server_side=True) as secured:
                                    secured.sendall(b"ok")
                                    accepted.append(True)
                            except ssl.SSLError:
                                accepted.append(False)

                    thread = Thread(target=receive, daemon=True)
                    thread.start()
                    try:
                        with socket.create_connection(address, timeout=5) as raw:
                            with client.wrap_socket(raw, server_hostname="localhost") as secured:
                                self.assertEqual(secured.recv(2), b"ok")
                                self.assertTrue(expected)
                    except ssl.SSLError:
                        self.assertFalse(expected)
                    finally:
                        thread.join(6)
                    self.assertEqual(accepted, [expected])
