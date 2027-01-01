"""End-to-end HTTPS checks using only the two local test users."""
import socket
import ssl
import unittest
from base64 import b64decode
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import requests
from settings import ACS, IDP, IP, LAB, SP, SSO


class Inputs(HTMLParser):
    def __init__(self, page):
        super().__init__()
        self.fields = {}
        self.feed(page.text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs["value"]


class Browser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for role, ip in IP.items():
            host = f"{role}.example.com"
            addresses = {item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
            if addresses != {ip}:
                raise RuntimeError(f"Check /etc/hosts. Expected {ip} for {host}.")

    def setUp(self):
        self.browser = requests.Session()
        self.browser.trust_env = False  # Only contact the two loopback hosts.
        self.browser.verify = str(LAB / "ca.crt")
        self.addCleanup(self.browser.close)

    def visit(self, url, data=None):
        return self.browser.request("POST" if data is not None else "GET", url, data=data,
                                    allow_redirects=False, timeout=12)

    def test_https_and_metadata(self):
        for role, ip in IP.items():
            host = f"{role}.example.com"
            ctx = ssl.create_default_context(cafile=str(LAB / "ca.crt"))
            with socket.create_connection((ip, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    self.assertIn(tls.version(), ("TLSv1.2", "TLSv1.3"))
            with socket.socket() as http:
                http.settimeout(2)
                self.assertNotEqual(http.connect_ex((ip, 80)), 0, "Another service owns HTTP port 80")
            meta = self.visit(f"https://{host}/metadata")
            self.assertEqual(meta.status_code, 200)
            self.assertEqual(meta.content, (LAB / "metadata" / (role + ".xml")).read_bytes())

    def start_flow(self, target):
        first = self.visit(SP + target)
        self.assertEqual(first.status_code, 302)
        url = first.headers["Location"]
        self.assertEqual(url.split("?")[0], SSO)
        self.assertIn("Signature=", url)
        login = self.visit(url)
        self.assertEqual(login.status_code, 200)
        self.assertIn('name="password"', login.text)
        return login

    def sign_in(self, target, uid):
        login = self.start_flow(target)
        data = Inputs(login).fields
        data.update(username=uid, password=uid.title() + "-Lab-722!")
        form = self.visit(IDP + "/login", data)
        self.assertEqual(form.status_code, 200)
        reply = Inputs(form).fields
        xml = b64decode(reply["SAMLResponse"])
        self.assertIn(b"EncryptedAssertion", xml)
        self.assertNotIn(b"NameID", xml)
        self.assertNotIn((uid + "@example.com").encode(), xml)
        result = self.visit(ACS, reply)
        self.assertEqual(result.status_code, 303)
        self.assertEqual(urljoin(SP, result.headers["Location"]), SP + target)
        page = self.visit(SP + target)
        self.assertEqual(page.status_code, 200)
        self.assertIn(uid + "@example.com", page.text)
        return page, reply

    def test_alice_one_login_two_services_and_replay_rejection(self):
        profile, used = self.sign_in("/service1", "alice")
        self.assertIn("Alice Rahman", profile.text)
        library = self.visit(SP + "/service2")
        self.assertEqual(library.status_code, 200)  # Redirects disabled.
        self.assertIn("Alice Rahman", library.text)
        self.assertEqual(self.visit(ACS, used).status_code, 400)
        self.assertTrue(all(cookie.secure and cookie.has_nonstandard_attr("HttpOnly")
                            for cookie in self.browser.cookies))

    def test_bob_direct_library_then_logout(self):
        page, _ = self.sign_in("/service2", "bob")
        result = self.visit(SP + "/logout", Inputs(page).fields)
        self.assertEqual(result.headers["Location"], IDP + "/sign-out")
        confirm = self.visit(IDP + "/sign-out")
        self.assertEqual(self.visit(IDP + "/sign-out", Inputs(confirm).fields).status_code, 200)
        self.start_flow("/service1")

    def test_password_rejected(self):
        login = self.start_flow("/service1")
        data = dict(Inputs(login).fields, username="alice", password="invalid-demo-value")
        self.assertEqual(self.visit(IDP + "/login", data).status_code, 401)
        self.assertEqual(self.visit(SP + "/service2").status_code, 302)

    def test_idp_session_reuse(self):
        self.sign_in("/service1", "alice")
        self.browser.cookies.clear(domain="sp.example.com")
        redirect = self.visit(SP + "/service2")
        self.assertEqual(redirect.status_code, 302)
        url = redirect.headers["Location"]
        self.assertEqual(url.split("?")[0], SSO)
        form = self.visit(url)
        self.assertNotIn('name="password"', form.text)
        self.assertEqual(self.visit(ACS, Inputs(form).fields).status_code, 303)
        self.assertIn("Alice Rahman", self.visit(SP + "/service2").text)

    def test_unsigned_request_and_unsolicited_post(self):
        url = self.visit(SP + "/service2").headers["Location"]
        self.assertEqual(urlsplit(url).hostname, "idp.example.com")
        self.assertEqual(self.visit(url.split("&Signature=")[0]).status_code, 400)
        self.assertEqual(self.visit(ACS, {"RelayState": "no", "SAMLResponse": "bad"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
