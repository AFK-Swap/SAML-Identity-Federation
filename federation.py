"""PySAML2 delegates XML signatures and encryption to xmlsec1."""
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from tempfile import NamedTemporaryFile

from defusedxml import ElementTree as ET
from saml2.client import Saml2Client
from saml2.config import IdPConfig, SPConfig
from saml2.saml import NameID
from saml2.server import Server
from saml2.sigver import get_pem_wrapped_unwrapped, pre_encryption_part

from settings import (ACS, AES256, IDP, NAME_FORMAT, OAEP, POST, REDIRECT, RSA256,
                      SHA256, SP, SSO, configuration)

NS = {"s": "urn:oasis:names:tc:SAML:2.0:assertion",
      "p": "urn:oasis:names:tc:SAML:2.0:protocol",
      "ds": "http://www.w3.org/2000/09/xmldsig#",
      "x": "http://www.w3.org/2001/04/xmlenc#"}


def require(valid, message):
    if not valid:
        raise ValueError(message)


def timestamp(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.tzinfo is not None, "Missing time zone")
    return dt


def fresh(value):
    age = datetime.now(timezone.utc) - timestamp(value)
    return -30 <= age.total_seconds() <= 300


def check_envelope(xml, request_id):
    """Enforce this lab's message shape before PySAML2 verifies signatures."""
    root = ET.fromstring(xml, forbid_dtd=True)
    require(root.tag == "{%s}Response" % NS["p"] and root.get("Version") == "2.0", "Expected Response")
    require(root.get("Destination") == ACS and root.get("InResponseTo") == request_id,
            "Wrong destination or request ID")
    require(root.findtext("s:Issuer", namespaces=NS) == IDP, "Wrong response issuer")
    require(fresh(root.get("IssueInstant")), "Invalid response time")
    require(root.find("p:Status/p:StatusCode", NS).get("Value") ==
            "urn:oasis:names:tc:SAML:2.0:status:Success", "Expected success status")
    require(len(root.findall("ds:Signature", NS)) == 1, "Expected one response signature")
    signed_info = root.find("ds:Signature/ds:SignedInfo", NS)
    require(signed_info.find("ds:SignatureMethod", NS).get("Algorithm") == RSA256,
            "Wrong signature algorithm")
    refs = signed_info.findall("ds:Reference", NS)
    require(len(refs) == 1 and refs[0].get("URI") == "#" + root.attrib["ID"]
            and refs[0].find("ds:DigestMethod", NS).get("Algorithm") == SHA256,
            "Wrong signature reference or digest")
    require(len(root.findall("s:EncryptedAssertion", NS)) == 1 and
            not root.findall(".//s:Assertion", NS), "Require one encrypted assertion only")
    data = root.find("s:EncryptedAssertion/x:EncryptedData", NS)
    require(data.find("x:EncryptionMethod", NS).get("Algorithm") == AES256 and
            data.find("ds:KeyInfo/x:EncryptedKey/x:EncryptionMethod", NS).get("Algorithm") == OAEP,
            "Unexpected encryption algorithm")


class IdentityProvider(Server):
    def __init__(self):
        super().__init__(config=IdPConfig().load(configuration("idp")))
        endpoints = self.metadata.assertion_consumer_service(SP, POST, "spsso")
        require(len(endpoints) == 1 and endpoints[0]["location"] == ACS, "Check SP metadata ACS")
        self.acs = endpoints[0]["location"]
        require(len(self.metadata.certs(SP, "any", "signing")) == 1, "Missing SP signing certificate")
        require(len(self.metadata.certs(SP, "any", "encryption")) == 1, "Missing SP encryption certificate")

    def _encrypt_assertion(self, encrypt_cert, sp_entity_id, response, node_xpath=None):
        # Override PySAML2 7.5.5's default Triple DES template. Get the
        # encryption key strictly from the trusted SP metadata.
        require(sp_entity_id == SP and encrypt_cert is None, "Unexpected key source")
        (_, certificate), = self.metadata.certs(sp_entity_id, "any", "encryption")
        pem, _ = get_pem_wrapped_unwrapped(certificate)
        template = pre_encryption_part(msg_enc=AES256, key_enc=OAEP)
        with NamedTemporaryFile(mode="w", suffix=".crt") as cert:
            cert.write(pem)
            cert.flush()
            return self.sec.encrypt_assertion(response, cert.name, template,
                                              key_type="aes-256", node_xpath=node_xpath)

    def accept_request(self, query):
        require(query["SigAlg"] == RSA256, "Require RSA-SHA256")
        req = self.parse_authn_request(query["SAMLRequest"], REDIRECT,
                                       relay_state=query["RelayState"], sigalg=query["SigAlg"],
                                       signature=query["Signature"]).message
        require(req.issuer.text == SP and req.destination == SSO, "Unregistered sender or SSO URL")
        require(req.assertion_consumer_service_url == self.acs and req.protocol_binding == POST,
                "Unregistered ACS or binding")
        require(req.id and fresh(req.issue_instant), "Stale request")
        return req.id

    def issue(self, user, request_id, authn_time):
        attrs = {k: [user[k]] for k in ("uid", "mail", "displayName")}
        response = self.create_authn_response(
            identity=attrs, in_response_to=request_id, destination=self.acs, sp_entity_id=SP,
            name_id=NameID(format=NAME_FORMAT, text=user["mail"]),
            authn={"class_ref": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                   "authn_instant": authn_time},
            sign_assertion=True, encrypt_assertion=True, sign_response=True,
            sign_alg=RSA256, digest_alg=SHA256)
        xml = str(response).encode()
        # Never send a browser a plaintext assertion, even on configuration errors.
        check_envelope(xml, request_id)
        return b64encode(xml).decode("ascii")


class ServiceProvider(Saml2Client):
    def __init__(self):
        super().__init__(config=SPConfig().load(configuration("sp")))
        endpoints = self.metadata.single_sign_on_service(IDP, REDIRECT)
        require(len(endpoints) == 1 and endpoints[0]["location"] == SSO, "Check IdP metadata SSO")
        require(len(self.metadata.certs(IDP, "any", "signing")) == 1, "Missing IdP signing certificate")

    def begin(self, relay):
        request_id, info = self.prepare_for_authenticate(
            entityid=IDP, relay_state=relay, binding=REDIRECT, response_binding=POST,
            sign=True, sigalg=RSA256, digest_alg=SHA256, nameid_format=NAME_FORMAT)
        return request_id, dict(info["headers"])["Location"]

    def consume(self, encoded, request_id, target):
        check_envelope(b64decode(encoded, validate=True), request_id)
        # PySAML2 verifies the Response signature, decrypts with the SP's
        # private key and checks the signed inner assertion and SAML conditions.
        result = self.parse_authn_request_response(encoded, POST, outstanding={request_id: target})
        require(result and len(result.assertions) == 1, "Expected exactly one assertion")
        a = result.assertion
        require(result.response.issuer.text == IDP and a.issuer.text == IDP, "Wrong issuer")
        require(a.signature and a.signature.signed_info.signature_method.algorithm == RSA256,
                "Signed assertion required")
        reference, = a.signature.signed_info.reference
        require(reference.uri == "#" + a.id and reference.digest_method.algorithm == SHA256,
                "Wrong assertion signature reference or digest")
        require(a.subject.name_id.format == NAME_FORMAT, "Invalid NameID format")
        cond = a.conditions
        now = datetime.now(timezone.utc)
        require(timestamp(cond.not_before) <= now < timestamp(cond.not_on_or_after), "Outside validity window")
        require(cond.audience_restriction and all(
            any(aud.text == SP for aud in rule.audience) for rule in cond.audience_restriction),
            "Wrong audience")
        confirmation, = a.subject.subject_confirmation
        bearer = confirmation.subject_confirmation_data
        require(confirmation.method == "urn:oasis:names:tc:SAML:2.0:cm:bearer" and
                bearer.recipient == ACS and bearer.in_response_to == request_id and
                now < timestamp(bearer.not_on_or_after), "Invalid bearer confirmation")
        user = {}
        for field in ("uid", "displayName", "mail"):
            value, = result.ava[field]
            require(value, "Missing attribute")
            user[field] = value
        require(result.name_id.text == user["mail"], "Identity mismatch")
        user["nameid"] = result.name_id.text
        return user
