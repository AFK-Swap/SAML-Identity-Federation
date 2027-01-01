"""Private server-side sessions for each process. Only opaque IDs go into cookies."""
from secrets import compare_digest, token_urlsafe
from time import monotonic

from flask import Flask, abort, g, render_template, request, send_file
from settings import IDP, LAB, SP


def token():
    return token_urlsafe(24)


def app_for(role):
    app = Flask(role)
    host = f"{role}.example.com"
    app.config.update(MAX_CONTENT_LENGTH=256 * 1024, TRUSTED_HOSTS=[host])
    cookie = "__Host-meridian-" + role
    sessions = {}
    lifetime = 1800

    @app.before_request
    def open_session():
        if not request.is_secure or request.host != host:
            abort(400)
        g.nonce = token()
        if request.endpoint in ("static", "metadata"):
            return
        now = monotonic()
        for sid in list(sessions):
            if sessions[sid][0] <= now:
                sessions.pop(sid)
        g.sid = request.cookies.get(cookie)
        if g.sid not in sessions:
            g.sid = token()
            sessions[g.sid] = (now + lifetime, {"csrf": token()})
        g.state = sessions[g.sid][1]

    def replace_session(**data):
        sessions.pop(g.sid, None)
        g.sid = token()
        g.state = {"csrf": token(), **data}
        sessions[g.sid] = (monotonic() + lifetime, g.state)

    app.replace_session = replace_session

    @app.after_request
    def secure(response):
        if hasattr(g, "sid"):
            response.set_cookie(cookie, g.sid, secure=True, httponly=True, samesite="Lax", path="/")
        response.headers.update({
            "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'self'; img-src 'self' data:; "
                f"script-src 'nonce-{getattr(g, 'nonce', '')}'; "
                f"form-action 'self' {SP} {IDP}; base-uri 'none'; frame-ancestors 'none'"),
        })
        return response

    @app.get("/metadata")
    def metadata():
        return send_file(LAB / "metadata" / (role + ".xml"), mimetype="application/xml")

    @app.errorhandler(400)
    @app.errorhandler(403)
    def rejected(error):
        return render_template("error.html", start=SP + "/service1"), error.code

    return app


def check_csrf():
    if not compare_digest(request.form.get("csrf", "").encode(), g.state["csrf"].encode()):
        abort(403)


def fields(data, names):
    if set(data) != set(names) or any(len(data.getlist(k)) != 1 or not data[k] for k in names):
        abort(400)
    return data


def audit(role, event):
    # Keep passwords, tokens and raw messages out of the terminal.
    print(f"[{role}] {event}", flush=True)
