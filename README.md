# SAML Identity Federation

Sign in once to open a student profile and a library portal. This local SAML 2.0 implementation runs an identity provider (IdP) and a service provider (SP) as separate Python processes. Only the IdP receives the password. The SP verifies the signed, encrypted assertion and creates a session shared by both services.

[Quick start](#quick-start) · [Authentication flow](#authentication-flow) · [Test results](evidence/checks.txt) · [Browser and network traces](evidence/README.md)

## Authentication flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant SP as Service provider
    participant IdP as Identity provider
    B->>SP: GET /service1
    SP-->>B: 302 Redirect with signed AuthnRequest
    B->>IdP: GET /sso via HTTP-Redirect
    IdP->>IdP: Verify the request against SP metadata
    IdP-->>B: Sign-in form
    B->>IdP: POST /login
    IdP-->>B: Signed Response with encrypted assertion
    B->>SP: POST /acs via HTTP-POST
    SP->>SP: Verify Response, decrypt and validate assertion
    SP-->>B: Set session cookie and redirect to /service1
    B->>SP: GET /service1 with SP cookie
    SP-->>B: Student profile
    B->>SP: GET /service2 with the same cookie
    SP-->>B: Library access
```

The [recorded browser trace](evidence/flow.txt) shows one login and one submission to the assertion consumer service (ACS). Opening the library reuses the SP session, so the browser makes no second trip to the IdP. If the SP needs a fresh assertion, a valid IdP session can also authorize a new request without another password prompt.

## Security design

| Control | Implementation |
| --- | --- |
| Federation trust | Each provider imports its peer’s entity ID, endpoints and public certificates from local [IdP metadata](evidence/metadata/idp.xml) or [SP metadata](evidence/metadata/sp.xml). Setup generates a fresh pair of metadata files for each installation. |
| Message integrity | The SP signs the HTTP-Redirect query, including RelayState, with RSA-SHA256. The IdP signs the assertion before encryption and signs the enclosing response afterward. |
| Assertion confidentiality | The IdP encrypts the assertion with AES-256-GCM and wraps the content key with RSA-OAEP using the SP encryption certificate from metadata. |
| Validation and replay protection | The ACS checks both signatures, issuer, audience, destination, recipient, validity window, request ID and RelayState. Each pending transaction expires after five minutes and can be used only once. |
| Transport and sessions | Five distinct RSA-3072 key pairs separate TLS, signing and encryption. Each host uses its own Secure, HttpOnly, SameSite=Lax cookie. Server-side sessions expire after 30 minutes or a restart. |

[Protocol specification and certificate roles](docs/PROTOCOL.md)

## Quick start

Run the commands as a regular user in **Kali Linux**. On Windows 11, use a Kali VMware guest and open Firefox inside the guest. No Docker, WSL or Windows host changes are required.

```bash
git clone https://github.com/AFK-Swap/SAML-Identity-Federation.git
cd SAML-Identity-Federation
```

Alternatively, choose **Code → Download ZIP**, extract the archive under your Kali home directory and open a terminal in the folder containing `setup.sh`. Avoid VMware shared folders because they can interfere with file permissions.

### Start the servers

The first setup requires internet access and may prompt for sudo. It installs missing packages, creates a Python virtual environment, generates certificates and configures a dedicated Firefox profile.

```bash
bash setup.sh
bash run.sh
```

Leave this terminal open. Once both servers report **Ready**, run the following in a second terminal in the same directory.

```bash
bash browser.sh
```

### Try both services

| Username | Password | Name shown |
| --- | --- | --- |
| `alice` | `Alice-Lab-722!` | Alice Rahman |
| `bob` | `Bob-Lab-722!` | Bob Hasan |

These passwords are intentionally public for the local demonstration. Never
reuse them. The IdP keeps salted password hashes in its local user store.

1. Open the [student profile](https://sp.example.com/service1). Sign in as Alice at `idp.example.com` and note the displayed name, email, NameID and session start time.
2. Select **Open library**. The [library](https://sp.example.com/service2) shows the same account and start time without another login. Compare the [profile](evidence/screenshots/02-service-a.png) and [library](evidence/screenshots/03-service-b.png) screenshots.
3. Select **Sign out**, then **End campus session**. Open the library directly and sign in as Bob. These two steps end the local sessions separately. The demo does not implement SAML Single Logout.

Press **Ctrl+C** in the server terminal to stop both processes. For later runs, use `bash run.sh` and `bash browser.sh` in separate terminals.

## Verification

Keep the servers running and use a third terminal in the project directory. Run the tests outside any packet capture to keep the browser trace easy to follow.

```bash
bash verify.sh
```

Both suites should finish with **OK**. The [recorded run](evidence/checks.txt) passed all 18 tests.

| Suite | Passed | Coverage |
| --- | ---: | --- |
| Protocol | 12/12 | Key separation, metadata, signatures, encryption, issuer, audience, timing and request correlation |
| Live HTTPS | 6/6 | Both accounts, direct library access, session reuse, sign-out, invalid credentials, replay rejection, TLS and HTTP refusal |

### What the browser and network can see

SAML-tracer shows the [decoded request](evidence/screenshots/04-request.png), its [query signature](evidence/screenshots/05-signature.png) and the [signed response](evidence/screenshots/06-response.png). The assertion remains encrypted even after the browser processes TLS. Wireshark sees encrypted TLS records on both connections.

| SAML-tracer | Wireshark |
| --- | --- |
| ![Encrypted assertion and wrapped key](evidence/screenshots/07-ciphertext.png) | ![TLS 1.3 traffic to both providers](evidence/screenshots/08-wireshark.png) |

[Reproduce the capture](docs/CAPTURE.md) · [Packet capture](evidence/lab.pcap) · [Independent Firefox run](evidence/firefox.txt)

## Local configuration

Setup adds missing host mappings to `/etc/hosts` and stops on conflicting entries. Both processes listen only on loopback port 443. Port 80 stays closed. If the launcher needs elevated privileges to bind the sockets, it drops them before starting the applications.

| Provider | Address | Metadata published locally |
| --- | --- | --- |
| Identity provider | `127.0.0.10` | [idp.example.com/metadata](https://idp.example.com/metadata) |
| Service provider | `127.0.0.11` | [sp.example.com/metadata](https://sp.example.com/metadata) |

Only the dedicated browser profile trusts the local certificate authority. The SP loads `.lab/metadata/idp.xml` and the IdP loads `.lab/metadata/sp.xml`. Keep the example metadata in `evidence/` separate from the files generated for your installation.

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| Package download fails | Check VM internet access, system clock and standard Kali repositories. Retry `bash setup.sh`. |
| Existing name entry | Use `grep -n 'example.com' /etc/hosts`. Correct only conflicting lab entries with `sudoedit /etc/hosts`, then rerun setup. |
| Port in use or HTTP refusal test fails | Run `sudo ss -ltnp '( sport = :443 or sport = :80 )'`. If both project servers are already running, use `bash browser.sh`. Otherwise, identify the conflicting service before stopping it. |
| Certificate warning | Open the lab via `bash browser.sh` inside Kali. Check name mappings and clock. Do not bypass the warning. |
| Firefox says profile in use | Reuse the open lab window or close it first. |
| Login interrupted | Start again from either service. A request lasts five minutes and is single-use. A second pending login in the same browser supersedes the first. |
| CFB deprecation warning | PySAML2 imports a legacy cipher table. The assertion uses AES-256-GCM. Check for both Ready lines and both OK results. |
| Permissions or virtual environment problems | Extract a fresh copy under your normal Kali home folder. Avoid `/mnt/hgfs` and do not run setup as root. |

## Reset and removal

To rotate keys, restore the user store or renew expired TLS certificates,
close the dedicated browser and stop the lab. Move the entire `.lab` folder
to a private location and rerun setup from the project directory.

```bash
mv .lab "$HOME/.saml-lab-backup-$(date +%s)"
bash setup.sh
```

The backup contains personal browser data and private keys. Keep it private.
For removal, delete only the entries added by setup for the two hostnames above in Kali's hosts
file using `sudoedit /etc/hosts`. Remove the project folder and any unneeded
private backups. System packages remain installed.

This is a local demonstration with public test credentials and in-memory sessions. Keep `.lab/`, `.venv/`, browser exports, private keys and backups out of version control.

## Code map

| File | Responsibility |
| --- | --- |
| `settings.py`, `provision.py` | Public IDs, configuration, key generation, users and metadata |
| `sp.py` | Both protected services, ACS validation and session creation |
| `idp.py` | Signed request processing, authentication and IdP session |
| `federation.py` | PySAML2, signing, encryption key selection and SAML checks |
| `web.py`, `serve.py`, `scripts/launch.py` | Server-side state, HTTPS, secure cookies and startup |
| `tests/` | Repeatable protocol and live HTTPS tests |

The two Flask applications use PySAML2 for SAML processing and xmlsec1 with OpenSSL for XML signatures and encryption. See [standards, dependencies and acknowledgments](docs/SOURCES.md).
