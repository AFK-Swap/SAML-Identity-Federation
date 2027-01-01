# Captured evidence

The January 1, 2027 demonstration ran in an isolated Kali Rolling 2026.4
environment with Python 3.14.11 and xmlsec1 1.3.12. Chrome for Testing 151
with SAML-tracer 1.9.5 captured Alice's run. Firefox ESR 153.8 independently
verified Bob's sign-in, access to both services and sign-out. Both browsers
trusted the generated local CA with certificate validation enabled. Your
installation generates its own certificates, identifiers and timestamps.

| Artifact | What to look for |
| --- | --- |
| [01 • Identity provider](screenshots/01-idp.png) | Login page before password entry |
| [02 • Service A](screenshots/02-service-a.png) | NameID and released attributes |
| [03 • Service B](screenshots/03-service-b.png) | Same user and session time as A |
| [04 • AuthnRequest](screenshots/04-request.png) | Decoded request and order of visits |
| [05 • Redirect signature](screenshots/05-signature.png) | SigAlg and Signature query parameters |
| [06 • Response](screenshots/06-response.png) | Matching InResponseTo, issuer, signed Response and success status |
| [07 • Ciphertext](screenshots/07-ciphertext.png) | EncryptedAssertion, RSA-OAEP wrapped key and AES-256-GCM ciphertext |
| [08 • Wireshark](screenshots/08-wireshark.png) | Both hostnames and TLS 1.3 encrypted application data |
| [Packet capture](lab.pcap) | 212 loopback packets recorded with tcpdump, zero dropped |
| [Browser and server events](flow.txt) | One login and one ACS transaction for both services |
| [Firefox check](firefox.txt) | Second browser and second test user |
| [Public IdP XML](metadata/idp.xml) and [SP XML](metadata/sp.xml) | Metadata used in this run. Do not replace the freshly generated files in your local installation |
| [Verification output](checks.txt) | 12 protocol checks and 6 live HTTPS checks |

To reproduce screenshot 08 from the included file, use
`tls && tcp.stream in {0,2}` in Wireshark. Frames 4 and 35 identify the SP
and IdP by SNI. Frames 11 and 37 contain the Server Hellos. Frame 41 shows
encrypted browser data sent to the IdP. TShark found zero decoded HTTP
packets. Stream and frame numbers will differ on a new capture.

In screenshots 04 and 06 the AuthnRequest ID and Response InResponseTo both
read `id-3TXQpwqwMl09Z0F4w`. See [capture instructions](../docs/CAPTURE.md)
to record a run on your own machine.
