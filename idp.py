"""The identity provider alone opens the password store."""
import json
from time import monotonic, time

from flask import abort, g, redirect, render_template, request
from werkzeug.security import check_password_hash
from federation import IdentityProvider
from settings import LAB, SP
from web import app_for, audit, check_csrf, fields

app = app_for("idp")
idp = IdentityProvider()
users = json.loads((LAB / "idp" / "users.json").read_text())
seen = {}


@app.get("/")
def home():
    return redirect(SP + "/service1")


@app.get("/sso")
def sso():
    q = fields(request.args, ("SAMLRequest", "RelayState", "SigAlg", "Signature"))
    if len(request.query_string) > 16384 or len(q["RelayState"]) > 80:
        abort(400)
    try:
        request_id = idp.accept_request(q)
    except Exception as exc:
        audit("IdP", f"Rejected AuthnRequest ({type(exc).__name__})")
        abort(400)
    now = monotonic()
    for key in list(seen):
        if seen[key] < now:
            del seen[key]
    if request_id in seen:
        abort(400)
    seen[request_id] = now + 360
    audit("IdP", "Verified signed AuthnRequest with SP metadata")
    g.state["login"] = (request_id, q["RelayState"], now + 300)
    if "uid" in g.state:
        audit("IdP", "Reused an existing IdP session")
        return finish()
    return render_template("login.html")


@app.post("/login")
def login():
    check_csrf()
    if "login" not in g.state or monotonic() >= g.state["login"][2]:
        abort(400)
    uid = request.form.get("username", "").strip().lower()
    user = users.get(uid)
    stored = (user or users["alice"])["hash"]
    if not check_password_hash(stored, request.form.get("password", "")) or not user:
        return render_template("login.html", error="Check your username and password."), 401
    app.replace_session(login=g.state["login"], uid=uid, authn_time=int(time()))
    audit("IdP", "Password accepted. Created IdP session")
    return finish()


def finish():
    rid, relay, _ = g.state.pop("login")
    encoded = idp.issue(users[g.state["uid"]], rid, g.state["authn_time"])
    audit("IdP", "Signed assertion, encrypted for SP, signed Response")
    return render_template("post.html", acs=idp.acs, response=encoded, relay=relay)


@app.route("/sign-out", methods=["GET", "POST"])
def sign_out():
    if request.method == "POST":
        check_csrf()
        app.replace_session()
        return render_template("logout.html", done=True, start=SP + "/service1")
    return render_template("logout.html", done=False)
