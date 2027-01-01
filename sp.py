"""A single service provider protects both campus services."""
from datetime import datetime, timezone
from time import monotonic

from flask import abort, g, redirect, render_template, request
from federation import ServiceProvider
from settings import IDP
from web import app_for, audit, check_csrf, fields, token

app = app_for("sp")
sp = ServiceProvider()


@app.get("/")
def home():
    return redirect("/service1")


@app.get("/service1")
@app.get("/service2")
def service():
    if "user" not in g.state:
        relay = token()
        rid, url = sp.begin(relay)
        g.state["pending"] = (rid, relay, request.path, monotonic() + 300)
        audit("SP", f"Protected {request.path} → signed AuthnRequest")
        return redirect(url)
    audit("SP", f"Granted {request.path} using the SP session")
    return render_template("service.html", first=request.path == "/service1",
                           user=g.state["user"], issued=g.state["issued"])


@app.post("/acs")
def acs():
    form = fields(request.form, ("RelayState", "SAMLResponse"))
    # Consume one pending transaction tied to the browser. Keep the target local.
    pending = g.state.pop("pending", None)
    if not pending:
        abort(400)
    rid, relay, target, deadline = pending
    if form["RelayState"] != relay or monotonic() >= deadline:
        abort(400)
    try:
        user = sp.consume(form["SAMLResponse"], rid, target)
    except Exception as exc:
        audit("SP", f"Rejected SAML Response ({type(exc).__name__})")
        abort(400)
    issued = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
    app.replace_session(user=user, issued=issued)
    audit("SP", "Verified Response, decrypted assertion and verified its signature")
    audit("SP", "Issuer, audience, times, recipient and request ID matched")
    return redirect(target, code=303)


@app.post("/logout")
def logout():
    check_csrf()
    app.replace_session()
    return redirect(IDP + "/sign-out", code=303)
