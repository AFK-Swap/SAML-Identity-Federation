# CSE722 Project 2 • Requirement review

The runnable lab covers the seven deployment steps and three bonus items
from the Fall 2026 project brief. See the [evidence index](../evidence/README.md)
for the actual screenshots and the [protocol guide](PROTOCOL.md) for key
roles and message order.

| Brief | Implementation and verification |
| --- | --- |
| i • Identity provider | Exact entity ID https://idp.example.com. Two hashed demo accounts. Alice and Bob both completed login |
| ii • Service provider | Exact entity ID https://sp.example.com. Both protected paths redirect anonymous users to the IdP. Direct entry at B was tested |
| iii • HTTPS | Separate host certificates and private keys. Both verified by hostname and CA. Port 80 refused connections on both IPs |
| iv • SAML keys | Separate IdP signing, SP signing and SP encryption keys. Tests checked five distinct public keys including TLS |
| v • Metadata exchange | Both parties import trusted local XML containing endpoints, entity IDs and certificates. Published copies match the generated XML |
| vi • First login | Signed Redirect request, password verification and signed POST response. SP checks signatures, issuer, audience, validity, destination, recipient and request ID. Service A shows NameID and attributes |
| vii • Single sign-on | One login POST and one ACS POST. Both services returned HTTP 200 with the same identity and session time |
| Bonus i | RSA-SHA256 Redirect signature. IdP signs the assertion before encrypting it with AES-256-GCM, wrapping the content key with the SP metadata encryption certificate, then signing the Response |
| Bonus ii | Original tcpdump capture and Wireshark screenshot show TLS 1.3 for both hosts |
| Bonus iii | SAML-tracer screenshots 04–07 show the signed request, signed envelope and encrypted assertion. An independent test rejects a bad inner signature inside a correctly signed envelope |
