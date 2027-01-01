# SAML 2.0 Web Browser SSO protocol

The SP initiates authentication. The browser reaches each party over HTTPS.
Both services share one SP entity ID and one local SP session.

| Party | Entity ID | URLs relative to entity ID |
| --- | --- | --- |
| Identity provider | `https://idp.example.com` | `/sso` (HTTP-Redirect), `/metadata`, `/login` |
| Service provider | `https://sp.example.com` | `/acs` (HTTP-POST), `/metadata`, `/service1`, `/service2` |

## Establish trust before login

The local administrator runs setup to generate public metadata and private
key material. The protected local filesystem is the trust channel. On startup,
the SP imports `.lab/metadata/idp.xml`. Its IDPSSODescriptor supplies the
IdP entity ID, Redirect SSO endpoint, request-signature requirement and IdP
signing certificate. The SP sends requests there and checks both XML signatures
against that certificate.

The IdP imports `.lab/metadata/sp.xml`. Its SPSSODescriptor identifies the SP,
the POST ACS, the NameID format, request and assertion signing flags and two
separate public certificates. The signing certificate verifies the Redirect
signature. The encryption certificate protects the assertion for that SP.
Only the configured metadata supplies trust keys. The example XML files in
the evidence folder describe a separate demonstration run.

## Message sequence

1. **Browser → SP.** A GET to either protected service starts a fresh
   transaction when the browser has no valid SP session. The SP remembers
   the local target path, request ID, random RelayState and a five-minute
   deadline server-side, bound to the browser's SP cookie.
2. **SP → browser → IdP.** A 302 carries a SAML HTTP-Redirect request to
   `/sso`. The AuthnRequest has an ID, Version, IssueInstant, Destination, SP
   Issuer, ACS URL, NameIDPolicy and HTTP-POST response binding. The request
   XML is DEFLATE-compressed, Base64-encoded and URL-escaped. The SP signs
   the encoded SAMLRequest, RelayState and SigAlg query fields in that order
   with RSA-SHA256. Signature travels separately in the query string.
3. **Browser ↔ IdP.** The IdP verifies that signature and checks issuer,
   freshness, destination, request ID, binding and the registered ACS. A new
   user supplies credentials to the IdP over HTTPS. An existing IdP session
   can authorize a fresh transaction without a password prompt.
4. **IdP → browser → SP.** The IdP signs the Assertion, encrypts it for the
   SP, then signs the Response containing the EncryptedAssertion. A form
   posts Base64 XML as SAMLResponse and the original RelayState to `/acs`.
   The visible envelope contains Issuer, ID, InResponseTo, IssueInstant,
   Destination, signature and status. NameID, subject confirmation, audience,
   conditions, authentication statement, user attributes and the assertion
   signature are encrypted.
5. **SP → browser.** The ACS consumes the pending transaction once. It requires
   the expected relay, issuer, recipient, destination, request ID and success
   status. PySAML2 verifies the outer signature, decrypts the assertion and
   checks its signature. The SP enforces assertion issuer, audience, bearer
   confirmation, NotBefore and NotOnOrAfter. Only then does it rotate the
   session ID and redirect to the saved local path. The profile displays
   NameID, uid, displayName and mail after verification.
6. **Browser → SP.** A GET to Service B in the same browser sends the existing
   SP cookie. The shared SP can return the library immediately without a
   second SAML transaction. A separate test also checks reuse of the IdP
   session when a new SP transaction is necessary.

## Keys and algorithms

Paths are relative to `.lab/`. Every row has a distinct RSA-3072 private
key with the same filename stem and the extension `.key`.

| Certificate | Purpose |
| --- | --- |
| `idp/tls.crt` | Browser authenticates the IdP host over TLS |
| `sp/tls.crt` | Browser authenticates the SP host over TLS |
| `idp/signing.crt` | IdP signs both Assertion and Response, SP verifies |
| `sp/signing.crt` | SP signs the Redirect query, IdP verifies |
| `sp/encryption.crt` | IdP wraps the content key for the SP, SP decrypts |

The browser trusts the local TLS issuer via `ca.crt`. The CA signing key is
discarded after provisioning. The self-signed SAML certificates are pinned
by the exchanged metadata. The lab uses TLS 1.2 or later, RSA-SHA256 XML
signatures, SHA-256 digests, AES-256-GCM assertion encryption and RSA-OAEP
key transport. The IdP selects the SP metadata descriptor with use="encryption".
The SP alone uses the corresponding private key to recover the content key.

## Errors and session lifetimes

A mismatched entity or endpoint must fail. The wrong SP signing certificate
prevents request verification. The wrong IdP signing certificate prevents
Response or Assertion verification. A stale SP encryption certificate makes
the reply undecryptable. An untrusted TLS issuer or hostname mismatch causes
a browser warning before login. Rotate keys and metadata together.

Login transactions and assertions last five minutes. A newer pending login
in the same browser replaces the earlier one. The two local sessions last
up to 30 minutes. Both cookies are Secure, HttpOnly, SameSite=Lax and
host-only. Both HTTPS hosts are under example.com, so the form POST is
same-site. The SP session can outlive the assertion that established it.
Sign-out clears the local SP session and asks the user to end the IdP session
as a separate step.
