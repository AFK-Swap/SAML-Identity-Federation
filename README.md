# CSE722 Project 2 • Federated single sign-on

Run the identity provider (IdP) and service provider (SP) as two Python
processes in a **Kali Linux VMware guest on Windows 11**. They listen only on
loopback. The guest's Firefox browser accesses both services. The Windows
host needs no configuration, and neither Docker nor WSL is required.

## First run

Download the ZIP from **Code → Download ZIP**. Extract it under your Kali
home directory. VMware shared folders may lack virtual environment or file
permission support. In the extracted folder containing `setup.sh`, open a
terminal and run the following commands. These also work in a Git clone.

```bash
bash setup.sh
bash run.sh
```

Run as your normal Kali user. First setup needs internet access. Enter your
Kali password when sudo prompts you. Keep the terminal open. After **both
Ready messages**, open another terminal in the same folder.

```bash
bash browser.sh
```

The dedicated browser opens the student profile and redirects to the IdP.

| Username | Password | Name shown |
| --- | --- | --- |
| `alice` | `Alice-Lab-722!` | Alice Rahman |
| `bob` | `Bob-Lab-722!` | Bob Hasan |

These passwords are intentionally public for the local demonstration. Never
reuse them. The IdP keeps salted password hashes in its local user store.

## Show one login across two services

1. Open [Service A • Student profile](https://sp.example.com/service1).
   Check the browser has redirected you to `idp.example.com`.
2. Sign in as Alice. Point out the name, username, email, NameID and start time.
3. Click **Open library**. [Service B](https://sp.example.com/service2)
   displays the same account and start time without asking for credentials.
   The terminal records one password check and access to both services.
4. Click **Sign out**, then **End campus session**. Open Service B directly.
   It requires a fresh login. Use Bob to show that the second account works.

To stop, press Ctrl+C in the first terminal and close the dedicated browser.
For subsequent launches, run `bash run.sh` and `bash browser.sh` in two
terminals. The demo runs offline once the dependencies are installed.

## Verify the deployment

Keep the services running and execute `bash verify.sh` in a third terminal,
outside your capture session. The two suites should both finish with **OK**.

* 12 protocol tests exercise real cryptographic operations and check signature
  enforcement, encryption, distinct keys, metadata, audience, issuer,
  timing, correlation and invalid messages.
* 6 live HTTPS tests exercise both users, both entry points, direct access to
  B, sign-out, rejection of bad credentials and repeated messages, IdP session
  reuse, TLS, HTTP refusal and published metadata.

The tests use separate sessions. They leave the Firefox login untouched.
See [recorded evidence](evidence/README.md), [repeat the capture](docs/CAPTURE.md),
[protocol and keys](docs/PROTOCOL.md), [requirements checklist](docs/CHECKLIST.md)
and [references](docs/SOURCES.md).

## Changes inside Kali

* Setup installs any missing Python, venv, xmlsec1, NSS tools, CA certificates
  and Firefox ESR packages with apt. Python dependencies go into `.venv/`.
* It checks Kali's `/etc/hosts` and appends only missing entries. A conflicting
  mapping stops setup.

  ```text
  127.0.0.10 idp.example.com # CSE722-SSO
  127.0.0.11 sp.example.com # CSE722-SSO
  ```

* The hidden `.lab/` directory holds the private keys, certificates, users,
  metadata and a dedicated Firefox profile. Only that profile trusts the lab
  CA. Running setup again preserves the existing keys.
* `run.sh` opens port 443 on each loopback address. Where sudo is required,
  a small standard-library launcher binds both sockets, then drops privileges
  before starting either application. The lab leaves HTTP port 80 closed.
* The SP imports `.lab/metadata/idp.xml`. The IdP imports
  `.lab/metadata/sp.xml`. The two public copies are available at
  [IdP metadata](https://idp.example.com/metadata) and
  [SP metadata](https://sp.example.com/metadata).
* The test services use one local administrative account and in-memory
  sessions. This is a teaching setup. Stop the processes after the demo.
  Sessions expire after 30 minutes or a restart. The two sign-out buttons
  end the local sessions in sequence. SAML Single Logout is outside this lab.

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| Package download fails | Check VM internet access, system clock and standard Kali repositories. Retry `bash setup.sh`. |
| Existing name entry | Use `grep -n 'example.com' /etc/hosts`. Correct only conflicting lab entries with `sudoedit /etc/hosts`, then rerun setup. |
| Port in use or HTTP refusal test fails | Run `sudo ss -ltnp '( sport = :443 or sport = :80 )'`. Close a previous lab launch or resolve the conflicting web service. |
| Certificate warning | Open the lab via `bash browser.sh` inside Kali. Check name mappings and clock. Do not bypass the warning. |
| Firefox says profile in use | Reuse the open lab window or close it first. |
| Login interrupted | Start again from either service. A request lasts five minutes and is single-use. A second pending login in the same browser supersedes the first. |
| CFB deprecation warning | PySAML2 imports a legacy cipher table. The assertion uses AES-256-GCM. Check for both Ready lines and both OK results. |
| Permissions or virtual environment problems | Extract a fresh copy under your normal Kali home folder. Avoid `/mnt/hgfs` and do not run setup as root. |

## Reset, removal and GitHub

To rotate keys, restore the user store or renew expired TLS certificates,
close the dedicated browser and stop the lab. Move the entire `.lab` folder
to a private location and rerun setup from the project directory.

```bash
mv .lab "$HOME/.cse722-lab-backup-$(date +%s)"
bash setup.sh
```

The backup contains personal browser data and private keys. Keep it private.
For removal, delete only the entries marked `# CSE722-SSO` in Kali's hosts
file using `sudoedit /etc/hosts`. Remove the project folder and any unneeded
private backups. System packages remain installed.

The supplied archive includes the code, example public metadata and lab-only
evidence. Keep `.gitignore` when uploading to GitHub. Exclude `.lab/`, `.venv/`,
raw browser exports, private keys and local backups. If you need to send the
project to a teammate, share the original ZIP or the clean repository.

## Code map

| File | Responsibility |
| --- | --- |
| `settings.py`, `provision.py` | Public IDs, configuration, key generation, users and metadata |
| `sp.py` | Both protected services, ACS validation and session creation |
| `idp.py` | Signed request processing, authentication and IdP session |
| `federation.py` | PySAML2, signing, encryption key selection and SAML checks |
| `web.py`, `serve.py`, `scripts/launch.py` | Server-side state, HTTPS, secure cookies and startup |
| `tests/` | Repeatable protocol and live HTTPS tests |
