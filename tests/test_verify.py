import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location("keybox_verify", os.path.join(ROOT, "scripts", "keybox_verify.py"))
kv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(kv)

HARDWARE_SUBJECT = "/serialNumber=f92009e853b6b045"


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_key(path: str) -> None:
    raw = path + ".raw"
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", raw)
    openssl("pkcs8", "-topk8", "-nocrypt", "-in", raw, "-out", path)


def make_self_signed(key: str, out: str, subject: str, serial: str) -> None:
    openssl("req", "-x509", "-new", "-key", key, "-out", out, "-days", "30",
            "-subj", subject, "-set_serial", serial)


def make_leaf(key: str, ca_cert: str, ca_key: str, out: str, serial: str) -> None:
    csr = out + ".csr"
    openssl("req", "-new", "-key", key, "-out", csr, "-subj", "/CN=Synthetic Leaf")
    openssl("x509", "-req", "-in", csr, "-CA", ca_cert, "-CAkey", ca_key, "-out", out,
            "-days", "7", "-set_serial", serial)


def read(path: str) -> str:
    with open(path) as f:
        return f.read()


def write_keybox(out: str, priv: str, certs: list[str]) -> None:
    chain = "".join(f'<Certificate format="pem">\n{read(c)}</Certificate>\n' for c in certs)
    xml = (
        '<?xml version="1.0"?>\n<AndroidAttestation><NumberOfKeyboxes>1</NumberOfKeyboxes>\n'
        '<Keybox DeviceID="synthetic"><Key algorithm="ecdsa">\n'
        f'<PrivateKey format="pem">\n{read(priv)}</PrivateKey>\n'
        f'<CertificateChain><NumberOfCertificates>{len(certs)}</NumberOfCertificates>\n{chain}'
        '</CertificateChain></Key></Keybox></AndroidAttestation>\n'
    )
    with open(out, "w") as f:
        f.write(xml)


class VerifyFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = self.tmp.name
        self.official_key = self.path("official.key")
        self.official_cert = self.path("official.pem")
        make_key(self.official_key)
        make_self_signed(self.official_key, self.official_cert, HARDWARE_SUBJECT, "0x1001")
        info = kv.cert_info(self.official_cert)
        info["path"] = self.official_cert
        self.roots = [info]
        self.leaf_key = self.path("leaf.key")
        make_key(self.leaf_key)

    def path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def keybox_signed_by(self, ca_cert: str, ca_key: str) -> str:
        leaf = self.path("leaf.pem")
        make_leaf(self.leaf_key, ca_cert, ca_key, leaf, "0x2002")
        out = self.path("keybox.xml")
        write_keybox(out, self.leaf_key, [leaf, ca_cert])
        return out

    def test_chain_to_official_root_passes(self) -> None:
        keybox = self.keybox_signed_by(self.official_cert, self.official_key)
        report = kv.verify_file(keybox, {}, self.roots, datetime.now(timezone.utc))
        self.assertTrue(report["ok"], report["checks"])
        self.assertEqual(report["root_kinds"], ["hardware"])

    def test_reissued_root_with_official_public_key_is_trusted(self) -> None:
        reissued = self.path("reissued.pem")
        make_self_signed(self.official_key, reissued, HARDWARE_SUBJECT, "0x1002")
        keybox = self.keybox_signed_by(reissued, self.official_key)
        report = kv.verify_file(keybox, {}, self.roots, datetime.now(timezone.utc))
        self.assertTrue(report["ok"], report["checks"])
        self.assertEqual(report["root_kinds"], ["hardware"])

    def test_forged_self_signed_hardware_subject_root_is_rejected(self) -> None:
        forged_key = self.path("forged.key")
        forged_cert = self.path("forged.pem")
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096", "-out", forged_key)
        make_self_signed(forged_key, forged_cert, HARDWARE_SUBJECT, "0x1003")
        keybox = self.keybox_signed_by(forged_cert, forged_key)
        report = kv.verify_file(keybox, {}, self.roots, datetime.now(timezone.utc))
        self.assertFalse(report["ok"])
        self.assertFalse(report["checks"]["root_trusted"])

    def test_revoked_leaf_is_rejected(self) -> None:
        keybox = self.keybox_signed_by(self.official_cert, self.official_key)
        revoked = {0x2002: {"status": "REVOKED", "reason": "KEY_COMPROMISE"}}
        report = kv.verify_file(keybox, revoked, self.roots, datetime.now(timezone.utc))
        self.assertFalse(report["ok"])
        self.assertFalse(report["checks"]["all_certificates_not_revoked"])

    def test_private_key_mismatch_is_rejected(self) -> None:
        leaf = self.path("leaf.pem")
        make_leaf(self.leaf_key, self.official_cert, self.official_key, leaf, "0x2002")
        other_key = self.path("other.key")
        make_key(other_key)
        keybox = self.path("keybox.xml")
        write_keybox(keybox, other_key, [leaf, self.official_cert])
        report = kv.verify_file(keybox, {}, self.roots, datetime.now(timezone.utc))
        self.assertFalse(report["ok"])
        self.assertFalse(report["checks"]["private_key_matches_leaf"])


class LiveFetchTests(unittest.TestCase):
    def test_crl_is_downloaded_on_every_load(self) -> None:
        def fake_urlopen(req: object, timeout: int) -> io.BytesIO:
            return io.BytesIO(b'{"entries": {"1f": {"status": "REVOKED"}}}')

        with mock.patch.object(kv.urllib.request, "urlopen", side_effect=fake_urlopen) as urlopen:
            kv.load_crl()
            rev, src, count = kv.load_crl()
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(src, kv.CRL_URL)
        self.assertEqual(count, 1)
        self.assertIn(0x1F, rev)


if __name__ == "__main__":
    unittest.main()
