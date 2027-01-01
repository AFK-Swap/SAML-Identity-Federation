"""Verify real signed and encrypted messages from the isolated lab."""
import json
import logging
import time
import unittest
from base64 import b64decode, b64encode
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from defusedxml import ElementTree as ET

from federation import IdentityProvider, NS, ServiceProvider, check_envelope
from settings import IDP, LAB, SP


class Protocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        logging.getLogger("saml2").setLevel(logging.CRITICAL)
        cls.idp = IdentityProvider()
        cls.sp = ServiceProvider()
        cls.alice = json.loads((LAB / "idp/users.json").read_text())["alice"]

    def setUp(self):
        self.rid, url = self.sp.begin("test-relay")
        self.query = dict(parse_qsl(urlsplit(url).query))

    def issue(self):
        return self.idp.issue(self.alice, self.rid, int(time.time()))

    def consume(self, response):
        return self.sp.consume(response, self.rid, "/service1")

    def test_separate_keys_and_metadata(self):
        keys = set()
        for role in ("idp", "sp"):
            root = ET.parse(LAB / "metadata" / f"{role}.xml")
            self.assertEqual(root.getroot().get("entityID"), IDP if role=="idp" else SP)
            for path in (LAB / role).glob("*.crt"):
                cert = x509.load_pem_x509_certificate(path.read_bytes())
                keys.add(cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))
                if path.stem != "tls":
                    query = f".//{{*}}KeyDescriptor[@use='{path.stem}']//{{*}}X509Certificate"
                    self.assertEqual(b64decode(root.findtext(query)), cert.public_bytes(Encoding.DER))
        self.assertEqual(len(keys), 5)

    def test_redirect_signature_covers_relay(self):
        self.assertEqual(self.idp.accept_request(self.query), self.rid)
        with self.assertRaises(Exception):
            self.idp.accept_request(dict(self.query, RelayState="different"))
        with self.assertRaises(Exception):
            self.idp.accept_request(dict(self.query, Signature=None))

    def test_encrypted_signed_round_trip(self):
        response = self.issue()
        xml = b64decode(response)
        check_envelope(xml, self.rid)
        self.assertNotIn(b"alice@example.com", xml)
        self.assertNotIn(b"NameID", xml)
        self.assertEqual(self.consume(response)["nameid"], "alice@example.com")

    def test_invalid_response_signature(self):
        xml = b64decode(self.issue())
        signature = ET.fromstring(xml).findtext("ds:Signature/ds:SignatureValue", namespaces=NS).encode()
        invalid = (b"A" if signature[:1] != b"A" else b"B") + signature[1:]
        edited = xml.replace(signature, invalid)
        self.assertNotEqual(xml, edited)
        with self.assertRaises(Exception):
            self.consume(b64encode(edited).decode())

    def test_unsigned_assertion_inside_signed_response(self):
        original = self.idp.create_authn_response

        def unsigned(**options):
            options["sign_assertion"] = False
            return original(**options)

        with patch.object(self.idp, "create_authn_response", unsigned):
            response = self.issue()
        with self.assertRaises(Exception):
            self.consume(response)

    def test_invalid_inner_signature_inside_valid_outer_signature(self):
        original = self.idp.sec.encrypt_assertion

        def invalid_inner(document, *args, **kwargs):
            # Isolate the inner check before the enclosing Response is signed.
            assertion = ET.fromstring(document).find(".//s:Assertion", NS)
            signature = assertion.findtext("ds:Signature/ds:SignatureValue", namespaces=NS)
            other = ("B" if signature[0] == "A" else "A") + signature[1:]
            self.assertIn(signature, document)
            return original(document.replace(signature, other), *args, **kwargs)

        with patch.object(self.idp.sec, "encrypt_assertion", invalid_inner):
            response = self.issue()
        with self.assertRaises(Exception):
            self.consume(response)

    def test_idp_refuses_plaintext_assertion(self):
        original = self.idp.create_authn_response

        def plaintext(**options):
            options["encrypt_assertion"] = False
            return original(**options)

        with patch.object(self.idp, "create_authn_response", plaintext):
            with self.assertRaisesRegex(ValueError, "encrypted assertion"):
                self.issue()

    def test_correlation(self):
        response = self.issue()
        with self.assertRaisesRegex(ValueError, "request ID"):
            self.sp.consume(response, "another-request", "/service2")

    def reject_signed_fixture(self, edit):
        # Make a test fixture BEFORE signing. This separates semantic checks
        # from signature failures. No route exposes this test helper.
        original = self.idp.setup_assertion

        def changed(*args, **kwargs):
            assertion = original(*args, **kwargs)
            edit(assertion)
            return assertion

        with patch.object(self.idp, "setup_assertion", changed):
            response = self.issue()
        with self.assertRaises(Exception):
            self.consume(response)

    def test_wrong_audience(self):
        def change(a):
            a.conditions.audience_restriction[0].audience[0].text = IDP
        self.reject_signed_fixture(change)

    def test_wrong_issuer(self):
        def change(a):
            a.issuer.text = SP
        self.reject_signed_fixture(change)

    def test_expired_assertion(self):
        def change(a):
            a.conditions.not_before = "2001-01-01T00:00:00Z"
            a.conditions.not_on_or_after = "2001-01-01T00:05:00Z"
        self.reject_signed_fixture(change)

    def test_future_assertion(self):
        def change(a):
            a.conditions.not_before = "2099-01-01T00:00:00Z"
            a.conditions.not_on_or_after = "2099-01-01T00:05:00Z"
        self.reject_signed_fixture(change)


if __name__ == "__main__":
    unittest.main()
