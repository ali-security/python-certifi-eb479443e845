import base64
import hashlib
import os
import re
import ssl
import unittest

import certifi

# SHA-256 fingerprints of the e-Tugra root certificates. They were removed
# from the bundle after e-Tugra's security incident (CVE-2023-37920): a
# chain issued under any of them must not be trusted.
DISTRUSTED_ETUGRA_ROOTS = {
    "E-Tugra Certification Authority":
        "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    "E-Tugra Global Root CA RSA v3":
        "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    "E-Tugra Global Root CA ECC v3":
        "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# SHA-256 fingerprint of the GLOBALTRUST 2020 root certificate. It was removed
# from the bundle after its long-running compliance issues (CVE-2024-39689):
# a chain issued under it must not be trusted.
DISTRUSTED_GLOBALTRUST_ROOTS = {
    "GLOBALTRUST 2020":
        "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# SHA-256 fingerprint of the emSign ECC Root CA - G3 root certificate. It was
# removed from the bundle (CVE-2026-144304): a chain issued under it must not
# be trusted.
DISTRUSTED_EMSIGN_ROOTS = {
    "emSign ECC Root CA - G3":
        "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}

# A root that is still in the bundle, used to prove the fingerprint lookup
# really sees the bundled certificates.
ISRG_ROOT_X1 = (
    "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
)

_PEM_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL
)


def _bundle_fingerprints() -> set:
    return {
        hashlib.sha256(base64.b64decode("".join(m.group(1).split()))).hexdigest()
        for m in _PEM_RE.finditer(certifi.contents())
    }


def _trust_store_fingerprints() -> set:
    context = ssl.create_default_context(cafile=certifi.where())
    return {
        hashlib.sha256(der).hexdigest()
        for der in context.get_ca_certs(binary_form=True)
    }


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_etugra_roots_not_in_bundle(self) -> None:
        fingerprints = _bundle_fingerprints()
        assert ISRG_ROOT_X1 in fingerprints
        present = [
            label
            for label, fingerprint in sorted(DISTRUSTED_ETUGRA_ROOTS.items())
            if fingerprint in fingerprints
        ]
        assert present == []
        assert "E-Tugra" not in certifi.contents()

    def test_etugra_roots_not_trusted(self) -> None:
        fingerprints = _trust_store_fingerprints()
        assert ISRG_ROOT_X1 in fingerprints
        present = [
            label
            for label, fingerprint in sorted(DISTRUSTED_ETUGRA_ROOTS.items())
            if fingerprint in fingerprints
        ]
        assert present == []

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        fingerprints = _bundle_fingerprints()
        assert ISRG_ROOT_X1 in fingerprints
        present = [
            label
            for label, fingerprint in sorted(DISTRUSTED_GLOBALTRUST_ROOTS.items())
            if fingerprint in fingerprints
        ]
        assert present == []
        assert "GLOBALTRUST 2020" not in certifi.contents()

    def test_globaltrust_roots_not_trusted(self) -> None:
        fingerprints = _trust_store_fingerprints()
        assert ISRG_ROOT_X1 in fingerprints
        present = [
            label
            for label, fingerprint in sorted(DISTRUSTED_GLOBALTRUST_ROOTS.items())
            if fingerprint in fingerprints
        ]
        assert present == []

    def test_emsign_roots_not_in_bundle(self) -> None:
        fingerprints = _bundle_fingerprints()
        assert ISRG_ROOT_X1 in fingerprints
        present = [
            label
            for label, fingerprint in sorted(DISTRUSTED_EMSIGN_ROOTS.items())
            if fingerprint in fingerprints
        ]
        assert present == []
        assert "emSign ECC Root CA - G3" not in certifi.contents()

    def test_emsign_roots_not_trusted(self) -> None:
        fingerprints = _trust_store_fingerprints()
        assert ISRG_ROOT_X1 in fingerprints
        present = [
            label
            for label, fingerprint in sorted(DISTRUSTED_EMSIGN_ROOTS.items())
            if fingerprint in fingerprints
        ]
        assert present == []
