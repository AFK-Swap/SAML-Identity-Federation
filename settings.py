"""Both parties use the same public identifiers, bindings and algorithms."""
from pathlib import Path
from saml2 import BINDING_HTTP_POST as POST, BINDING_HTTP_REDIRECT as REDIRECT

ROOT = Path(__file__).resolve().parent
LAB = ROOT / ".lab"
IP = {"idp": "127.0.0.10", "sp": "127.0.0.11"}
IDP = "https://idp.example.com"
SP = "https://sp.example.com"
SSO = IDP + "/sso"
ACS = SP + "/acs"
RSA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
AES256 = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
OAEP = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"
NAME_FORMAT = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"


def keypair(role, purpose):
    base = LAB / role / purpose
    return {"key_file": str(base.with_suffix(".key")), "cert_file": str(base.with_suffix(".crt"))}


def configuration(role):
    """Each party reads its peer's public metadata and only its own private keys."""
    peer = "sp" if role == "idp" else "idp"
    common = {
        "metadata": {"local": [str(LAB / "metadata" / (peer + ".xml"))]},
        "only_use_keys_in_metadata": True,
        "signing_algorithm": RSA256, "digest_algorithm": SHA256,
        "delete_tmpfiles": True, **keypair(role, "signing"),
    }
    if role == "idp":
        return {
            **common, "entityid": IDP,
            "service": {"idp": {
                "endpoints": {"single_sign_on_service": [(SSO, REDIRECT)]},
                "want_authn_requests_signed": True,
                "sign_response": True, "sign_assertion": True,
                "policy": {"default": {
                    "lifetime": {"minutes": 5},
                    "name_form": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
                }},
            }},
        }
    return {
        **common, "entityid": SP, "encryption_keypairs": [keypair("sp", "encryption")],
        "service": {"sp": {
            "endpoints": {"assertion_consumer_service": [(ACS, POST)]},
            "allow_unsolicited": False, "authn_requests_signed": True,
            "want_assertions_signed": True, "want_response_signed": True,
            "name_id_format": NAME_FORMAT,
        }},
    }
