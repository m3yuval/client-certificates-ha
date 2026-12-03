"""Local, single-CA store. The locked index is public metadata (not encrypted).

An authenticated, encrypted snapshot contains the CA signing key, certificate and
device inventory. The original CA passphrase unlocks it; no separate backup
password, escrow, or recovery path exists. By default no device key is retained.
Opt-in PKCS#12 copies are included in the encrypted snapshot (including exports)
and still require their original separate bundle passphrase to open. Deleting an
index entry also removes its retained copy, but does not revoke the certificate
or remove previously exported copies.
The store expects an application-owned Linux directory, not a network share.
"""
import base64
import fcntl
import json
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MAGIC = b"HACERT-BACKUP\x01"
MAX_BACKUP = 1024 * 1024
MAX_RETAINED_BUNDLES = 32
MAX_BUNDLE_BYTES = 16 * 1024
UTC = timezone.utc


def _now():
    return datetime.now(UTC).replace(microsecond=0)


def _password(value):
    if not isinstance(value, str) or len(value) < 12:
        raise ValueError("Use a passphrase of at least 12 characters.")
    raw = value.encode("utf-8")
    if len(raw) > 256 or b"\x00" in raw:
        raise ValueError("Passphrase too long or contains a NUL.")
    return raw


def _label(value):
    if not (isinstance(value, str) and value and value == value.strip()
            and value.isprintable() and len(value.encode("utf-8")) <= 64):
        raise ValueError("Use a printable device name of up to 64 UTF-8 bytes.")
    return value


def _serial(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"(?:[1-9A-F][0-9A-F]{0,38}|[1-7][0-9A-F]{39})", value):
        raise ValueError("Invalid certificate serial.")
    return value


def _decode_bundle(encoded):
    if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_BUNDLE_BYTES + 2) // 3):
        raise ValueError("Invalid retained bundle.")
    bundle = base64.b64decode(encoded, validate=True)
    if not 0 < len(bundle) <= MAX_BUNDLE_BYTES:
        raise ValueError("Invalid retained bundle.")
    return bundle


def _json(data):
    return json.dumps(data, separators=(",", ":"), ensure_ascii=True).encode()


def _cipher(password, salt):
    key = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password)
    return AESGCM(key)


def _seal(content, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    blob = MAGIC + salt + nonce + _cipher(password, salt).encrypt(nonce, _json(content), MAGIC)
    if len(blob) > MAX_BACKUP:
        raise ValueError("Certificate inventory is full.")
    return blob


def _open(blob, password):
    if not isinstance(blob, bytes) or len(blob) > MAX_BACKUP or not blob.startswith(MAGIC):
        raise ValueError("Invalid backup format.")
    offset = len(MAGIC)
    if len(blob) < offset + 44:
        raise ValueError("Invalid backup length.")
    salt, nonce = blob[offset:offset+16], blob[offset+16:offset+28]
    try:
        plain = _cipher(password, salt).decrypt(nonce, blob[offset+28:], MAGIC)
        return json.loads(plain)
    except (InvalidTag, ValueError, RecursionError):
        raise ValueError("Incorrect CA passphrase or invalid backup.") from None


def _usage(is_ca):
    return x509.KeyUsage(digital_signature=not is_ca, content_commitment=False,
                         key_encipherment=False, data_encipherment=False,
                         key_agreement=False, key_cert_sign=is_ca, crl_sign=is_ca,
                         encipher_only=False, decipher_only=False)


def _name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])


def _builder(subject, issuer, pub, issuer_pub, start, end, *, ca):
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(end)
            .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), True)
            .add_extension(_usage(ca), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), False))


def _validate(content, *, require_current=True):
    """Accept only our single-key, self-signed P-256 client-CA snapshot format."""
    try:
        fields = {"cert", "key", "devices"}
        if set(content) not in (fields, fields | {"bundles"}):
            raise ValueError
        cert = x509.load_pem_x509_certificate(content["cert"].encode("ascii"))
        key = ser.load_pem_private_key(content["key"].encode("ascii"), None)
        pub = cert.public_key()
        if not (isinstance(key, ec.EllipticCurvePrivateKey)
                and isinstance(key.curve, ec.SECP256R1)
                and isinstance(pub, ec.EllipticCurvePublicKey)
                and pub.public_numbers() == key.public_key().public_numbers()
                and isinstance(cert.signature_hash_algorithm, hashes.SHA256)
                and cert.issuer == cert.subject
                and cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                    == x509.BasicConstraints(ca=True, path_length=0)
                and cert.extensions.get_extension_for_class(x509.KeyUsage).value == _usage(True)):
            raise ValueError
        cert.verify_directly_issued_by(cert)
        if require_current and not cert.not_valid_before_utc <= _now() < cert.not_valid_after_utc:
            raise ValueError
        serials = set()
        retained = set()
        if not isinstance(content["devices"], list):
            raise ValueError
        for record in content["devices"]:
            fields = {"label", "serial", "expires"}
            if set(record) not in (fields, fields | {"retained"}):
                raise ValueError
            _label(record["label"])
            serial = _serial(record["serial"])
            if serial in serials:
                raise ValueError
            end = datetime.fromisoformat(record["expires"])
            if not cert.not_valid_before_utc < end <= cert.not_valid_after_utc:
                raise ValueError
            serials.add(serial)
            if "retained" in record:
                if record["retained"] is not True:
                    raise ValueError
                retained.add(serial)
        bundles = content.get("bundles", {})
        if not (isinstance(bundles, dict) and len(bundles) <= MAX_RETAINED_BUNDLES
                and bundles.keys() == retained):
            raise ValueError
        for encoded in bundles.values():
            _decode_bundle(encoded)
        return cert, key
    except (AttributeError, KeyError, TypeError, ValueError, InvalidSignature,
            UnsupportedAlgorithm, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise ValueError("Invalid CA, key, certificate dates, or device inventory.") from None


class Store:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.root / "state.json"

    @contextmanager
    def _lock(self):
        fd = os.open(self.root / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _read(self):
        try:
            return json.loads(self.path.read_bytes())
        except FileNotFoundError:
            raise ValueError("No CA configured.") from None

    def _unlock(self, password, *, require_current=True):
        state = self._read()
        content = _open(base64.b64decode(state["backup"], validate=True), password)
        ca, key = _validate(content, require_current=require_current)
        if (content["cert"], content["devices"]) != (state["cert"], state["devices"]):
            raise ValueError("Stored index does not match encrypted CA snapshot.")
        return content, ca, key

    def _write(self, content, backup):
        public = {"cert": content["cert"], "devices": content["devices"],
                  "backup": base64.b64encode(backup).decode("ascii")}
        fd, path = tempfile.mkstemp(dir=self.root)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(_json(public))
                f.flush()
                os.fsync(f.fileno())
            os.replace(path, self.path)
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(path).unlink(missing_ok=True)

    def status(self) -> dict:
        with self._lock():
            if not self.path.exists():
                return {"ca": None, "devices": []}
            state = self._read()
            cert = x509.load_pem_x509_certificate(state["cert"].encode("ascii"))
            fingerprint = cert.fingerprint(hashes.SHA256()).hex(":").upper()
            common_names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            name = common_names[0].value if common_names else cert.subject.rfc4514_string()
            return {"ca": {"name": name, "expires": cert.not_valid_after_utc.isoformat(),
                           "fingerprint": fingerprint},
                    "devices": [{"retained": False, **row} for row in state["devices"]]}

    def initialize(self, password: str) -> None:
        pw = _password(password)
        with self._lock():
            if self.path.exists():
                raise ValueError("CA already configured.")
            start = _now()
            key = ec.generate_private_key(ec.SECP256R1())
            name = _name("Home Assistant Client Certificate CA")
            cert = _builder(name, name, key.public_key(), key.public_key(),
                            start-timedelta(minutes=5), start+timedelta(days=3650),
                            ca=True).sign(key, hashes.SHA256())
            content = {"key": key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8,
                                                ser.NoEncryption()).decode("ascii"),
                       "cert": cert.public_bytes(ser.Encoding.PEM).decode("ascii"), "devices": []}
            self._write(content, _seal(content, pw))

    def ca_pem(self) -> bytes:
        with self._lock():
            return self._read()["cert"].encode("ascii")

    def issue(self, label: str, ca_password: str, bundle_password: str, days: int = 365,
              *, retain: bool = False) -> bytes:
        return self._issue(_label(label), ca_password, bundle_password, days, retain=retain)

    def rotate(self, serial: str, ca_password: str, bundle_password: str,
               *, days: int = 365, retain: bool = False) -> bytes:
        """Issue a fresh key and certificate with the current label of a record."""
        return self._issue(None, ca_password, bundle_password, days,
                           retain=retain, source_serial=_serial(serial))

    def _issue(self, label: str | None, ca_password: str, bundle_password: str, days: int,
               *, retain: bool, source_serial: str | None = None) -> bytes:
        pw, bundle_pw = _password(ca_password), _password(bundle_password)
        if pw == bundle_pw:
            raise ValueError("Use a different passphrase for the device bundle.")
        if type(days) is not int or not 1 <= days <= 365:
            raise ValueError("Validity must be between 1 and 365 days.")
        if type(retain) is not bool:
            raise ValueError("Invalid retention choice.")
        with self._lock():
            content, ca, key = self._unlock(pw)
            if source_serial is not None:
                label = self._record(content, source_serial)["label"]
            assert label is not None
            if retain and len(content.get("bundles", {})) >= MAX_RETAINED_BUNDLES:
                raise ValueError("Retained bundle storage is full.")
            now = _now()
            end = now + timedelta(days=days)
            if end > ca.not_valid_after_utc:
                raise ValueError("Requested certificate would outlive the CA.")
            device = ec.generate_private_key(ec.SECP256R1())
            leaf = (_builder(_name(label), ca.subject, device.public_key(), key.public_key(),
                             max(ca.not_valid_before_utc, now-timedelta(minutes=5)), end, ca=False)
                    .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False)
                    .sign(key, hashes.SHA256()))
            serial = format(leaf.serial_number, "X")
            if serial == format(ca.serial_number, "X") or any(r["serial"] == serial for r in content["devices"]):
                raise ValueError("Serial collision. Please retry.")
            bundle = pkcs12.serialize_key_and_certificates(
                label.encode("utf-8"), device, leaf, [ca], ser.BestAvailableEncryption(bundle_pw))
            record = {"label": label, "serial": serial, "expires": end.isoformat()}
            if retain:
                if len(bundle) > MAX_BUNDLE_BYTES:
                    raise ValueError("Bundle exceeds retained storage limit.")
                content.setdefault("bundles", {})[serial] = base64.b64encode(bundle).decode("ascii")
                record["retained"] = True
            content["devices"].append(record)
            self._write(content, _seal(content, pw))
            return bundle

    @staticmethod
    def _record(content, serial):
        for record in content["devices"]:
            if record["serial"] == serial:
                return record
        raise ValueError("No certificate record with that serial.")

    def rename(self, serial: str, label: str, ca_password: str) -> None:
        """Change the inventory label without changing signed or retained material."""
        serial, label, pw = _serial(serial), _label(label), _password(ca_password)
        with self._lock():
            content, _, _ = self._unlock(pw, require_current=False)
            record = self._record(content, serial)
            if record["label"] != label:
                record["label"] = label
                self._write(content, _seal(content, pw))

    def download(self, serial: str, ca_password: str) -> bytes:
        """Return the unchanged, still password-encrypted PKCS#12 for an opt-in entry."""
        serial, pw = _serial(serial), _password(ca_password)
        with self._lock():
            content, _, _ = self._unlock(pw, require_current=False)
            encoded = content.get("bundles", {}).get(serial)
            if encoded is None:
                raise ValueError("No retained bundle for that serial.")
            return _decode_bundle(encoded)

    def delete(self, serial: str, ca_password: str) -> None:
        """Forget one inventory entry and its saved bundle without revoking the certificate."""
        serial, pw = _serial(serial), _password(ca_password)
        with self._lock():
            # An expired CA cannot sign again, but remains usable for inventory cleanup.
            content, _, _ = self._unlock(pw, require_current=False)
            devices = content["devices"]
            for index, record in enumerate(devices):
                if record["serial"] == serial:
                    del devices[index]
                    if record.get("retained"):
                        del content["bundles"][serial]
                        if not content["bundles"]:
                            del content["bundles"]
                    self._write(content, _seal(content, pw))
                    return
            raise ValueError("No certificate record with that serial.")

    def export_backup(self) -> bytes:
        with self._lock():
            return base64.b64decode(self._read()["backup"], validate=True)

    def restore_backup(self, data: bytes, password: str) -> None:
        pw = _password(password)
        with self._lock():
            if self.path.exists():
                raise ValueError("Restore is allowed only into an empty store.")
            content = _open(data, pw)
            _validate(content)
            self._write(content, data)
