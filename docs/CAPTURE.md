# Reproduce the bonus evidence in Kali

Use the dedicated Firefox profile in Kali. All packets travel over the VM's
loopback interface. Capturing on the Windows adapter will miss them.

## Prepare once

1. Start both services and open the lab browser as shown in [README](../README.md).
2. Install [SAML-tracer for Firefox](https://addons.mozilla.org/firefox/addon/saml-tracer/)
   in this profile. The extension can see login fields. Use only the demo
   accounts. Close the lab browser after installation.
3. If needed, run `sudo apt-get install tcpdump wireshark`. The capture script
   uses sudo for tcpdump. Open the capture in Wireshark as your normal user.

## Record a fresh login

1. Restart the servers with Ctrl+C and `bash run.sh` to clear previous sessions.
2. In a second terminal in the project directory run `bash capture.sh`.
   Wait for the listening message. It captures only HTTPS traffic involving
   the two lab IPs. The file is under `.lab/captures/`.
3. In a third terminal run `bash browser.sh --blank`. Open SAML-tracer using
   the toolbar or **Alt+Shift+S**. Clear any old entries. Keep **Show protocol
   requests only** off so both service visits are visible.
4. Visit `https://sp.example.com/service1`. Capture the login page before
   typing the password. Sign in as Alice once. Capture the profile showing
   the account and session start time. Click **Open library** and capture
   Service B with matching details.
5. Pause SAML-tracer. Press Ctrl+C in the capture terminal. Leave the browser
   open to inspect the recorded messages. Run the automated tests separately
   to avoid adding unrelated traffic to the trace.

## Inspect SAML-tracer

| Select | Evidence to save |
| --- | --- |
| GET to IdP `/sso`, **SAML** tab | AuthnRequest ID, Issuer, Destination, ACS and HTTP-POST response binding |
| Same GET, **Parameters** tab | SAMLRequest, RelayState, SigAlg ending in rsa-sha256 and Signature. Redirect signatures travel in the query |
| POST to SP `/acs`, **SAML** tab | InResponseTo matching the request ID, Issuer, Destination, SignatureValue, SHA-256 digest and success status |
| Same POST, farther down | EncryptedAssertion, aes256-gcm, EncryptedKey, rsa-oaep-mgf1p and two CipherValue fields. The second contains the encrypted assertion |
| Full request list | One login POST, one ACS POST, then the two successful service visits |
| Server terminal | SP verification and decryption messages. The test suite separately rejects an invalid inner signature |

The decoded Response should contain no readable NameID or assertion attributes.
The outer signature stays visible. The assertion signature is protected by
encryption and verified after decryption. The resulting service HTML can show
the user's name and email. Avoid capturing the login POST parameters, Cookie
headers or raw browser exports. Clear the tracer afterward.

## Inspect TLS in Wireshark

Open the saved packet file with **File → Open**. Use Ctrl+H in the file
chooser to show hidden folders if necessary. Apply this display filter.

```text
tls && (ip.addr == 127.0.0.10 || ip.addr == 127.0.0.11)
```

Find Client Hello entries with SNI for both names and the corresponding
Server Hellos. Expand **Transport Layer Security** on an Application Data
record. Select **Encrypted Application Data** to highlight the ciphertext.
Capture the hostnames, version and encrypted bytes. A filter of `http.request`
should show no readable HTTP requests without TLS decryption keys.

TLS 1.3 retains a legacy record version of 0x0303, which can appear as
TLS 1.2 in the details pane. Check the negotiated version in Server Hello.
TLS protects browser connections. XML encryption separately protects the
assertion even when the browser has received the HTTPS response.
