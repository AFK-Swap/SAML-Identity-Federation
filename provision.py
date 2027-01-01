"""Create the local trust material and user store once. Never save the CA key."""
import base64
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from werkzeug.security import generate_password_hash

from settings import ACS, IDP, LAB, NAME_FORMAT, POST, REDIRECT, ROOT, SP, SSO

PEM = serialization.Encoding.PEM
NOW = datetime.now(timezone.utc)


def issue(name, kind, ca=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer, issuer = (ca[0], ca[1].subject) if ca else (key, subject)
    is_ca = kind == "ca"
    builder = (x509.CertificateBuilder()
               .subject_name(subject).issuer_name(issuer)
               .serial_number(x509.random_serial_number()).public_key(key.public_key())
               .not_valid_before(NOW - timedelta(minutes=10))
               .not_valid_after(NOW + timedelta(days=730 if is_ca else 365))
               .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True)
               .add_extension(x509.KeyUsage(
                   digital_signature=kind in ("tls", "signing"), content_commitment=False,
                   key_encipherment=kind in ("tls", "encryption"), data_encipherment=False,
                   key_agreement=False, key_cert_sign=is_ca, crl_sign=is_ca,
                   encipher_only=False, decipher_only=False), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False))
    if kind == "tls":
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False))
    return key, builder.sign(signer, hashes.SHA256())


def descriptor(folder, role):
    def publish(use):
        cert = x509.load_pem_x509_certificate((folder / role / f"{use}.crt").read_bytes())
        der = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
        return f'''    <md:KeyDescriptor use="{use}">
      <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{der}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>'''

    if role == "idp":
        entity, tag, flags = IDP, "IDPSSODescriptor", 'WantAuthnRequestsSigned="true"'
        endpoint = f'<md:SingleSignOnService Binding="{REDIRECT}" Location="{SSO}"/>'
        keys = publish("signing")
    else:
        entity, tag = SP, "SPSSODescriptor"
        flags = 'AuthnRequestsSigned="true" WantAssertionsSigned="true"'
        endpoint = f'<md:AssertionConsumerService Binding="{POST}" Location="{ACS}" index="0" isDefault="true"/>'
        keys = publish("signing") + "\n" + publish("encryption")
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
 xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity}">
  <md:{tag} protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" {flags}>
{keys}
    <md:NameIDFormat>{NAME_FORMAT}</md:NameIDFormat>
    {endpoint}
  </md:{tag}>
</md:EntityDescriptor>
'''


def main():
    os.umask(0o077)
    if LAB.exists():
        if not (LAB / "ready").is_file():
            raise SystemExit("Incomplete .lab directory. See the reset steps in README.md.")
        print("Keeping existing certificates, metadata and users.")
        return
    with TemporaryDirectory(dir=ROOT, prefix=".provision-") as tmp:
        folder = Path(tmp)
        ca = issue("Meridian SSO Lab CA", "ca")
        (folder / "ca.crt").write_bytes(ca[1].public_bytes(PEM))
        (folder / "metadata").mkdir()
        for role in ("sp", "idp"):
            (folder / role).mkdir()
            purposes = ["tls", "signing", "encryption"] if role == "sp" else ["tls", "signing"]
            for purpose in purposes:
                name = role + ".example.com" if purpose == "tls" else f"{role}.example.com SAML {purpose}"
                key, cert = issue(name, purpose, ca if purpose == "tls" else None)
                base = folder / role / purpose
                base.with_suffix(".key").write_bytes(key.private_bytes(
                    PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
                base.with_suffix(".crt").write_bytes(cert.public_bytes(PEM))
            (folder / "metadata" / f"{role}.xml").write_text(descriptor(folder, role))
        users = {}
        for uid, display in [("alice", "Alice Rahman"), ("bob", "Bob Hasan")]:
            users[uid] = {"uid": uid, "displayName": display, "mail": f"{uid}@example.com",
                          "hash": generate_password_hash(f"{uid.title()}-Lab-722!")}
        (folder / "idp" / "users.json").write_text(json.dumps(users, indent=2))
        (folder / "ready").touch()
        folder.rename(LAB)
    print("Created five independent key pairs, two metadata documents and two test users.")


if __name__ == "__main__":
    main()
