# References and acknowledgement

* OASIS, [SAML 2.0 Core](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf),
  [Bindings](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf),
  [Profiles](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)
  and [Metadata](https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf).
  Protocol fields, Web Browser SSO and Redirect/POST bindings.
* [PySAML2 7.5.5](https://pypi.org/project/pysaml2/7.5.5/) and
  [configuration reference](https://pysaml2.readthedocs.io/en/latest/howto/config.html).
  SAML messages, metadata import, signing and verification.
* [XML Security Library](https://www.aleksey.com/xmlsec/) and
  [W3C XML Encryption 1.1](https://www.w3.org/TR/xmlenc-core1/).
  Digital signatures and XML encryption using xmlsec1 with OpenSSL.
* [Flask](https://flask.palletsprojects.com/), [Jinja](https://jinja.palletsprojects.com/)
  and [Werkzeug](https://werkzeug.palletsprojects.com/). Routing, templates,
  HTTPS lab serving and password hashes.
* [cryptography X.509](https://cryptography.io/en/latest/x509/),
  [defusedxml](https://pypi.org/project/defusedxml/),
  [Requests](https://requests.readthedocs.io/) and
  [NSS certutil](https://nss-crypto.org/reference/security/nss/legacy/tools/certutil/index.html).
  Key generation, safe XML parsing, HTTPS testing and certificate trust.
  Dependencies are pinned in `requirements.txt`.
* [SAML-tracer 1.9.5](https://github.com/SimpleSAMLphp/SAML-tracer/releases/tag/samltracer-1.9.5),
  [Playwright](https://playwright.dev/python/), [WebDriver BiDi](https://w3c.github.io/webdriver-bidi/),
  [tcpdump](https://www.tcpdump.org/) and [Wireshark](https://www.wireshark.org/docs/).
  Browser testing, tracing and packet inspection.
* OpenAI, [ChatGPT / Codex](https://chatgpt.com/), December 2026 and January 2027.
  AI assistance was used to design and implement the project, generate the
  setup and testing scripts, run verification and capture the evidence, and
  draft the documentation. The requirements came from the CSE722 Fall 2026
  Project 2 brief.
