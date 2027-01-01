"""Serve one party over HTTPS on its pre-opened loopback socket."""
import logging
import os
import ssl
import sys
from threading import Lock

from werkzeug.serving import WSGIRequestHandler, make_server
from settings import IP, keypair


class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass  # Redirect query strings contain signed protocol data.


def main(role, fd):
    logging.getLogger("saml2").setLevel(logging.CRITICAL)
    if role == "sp":
        from sp import app
    else:
        from idp import app
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    pair = keypair(role, "tls")
    context.load_cert_chain(pair["cert_file"], pair["key_file"])
    # Accept concurrent browser connections and serialize access to lab state.
    lock = Lock()

    def application(environ, start_response):
        with lock:
            return app(environ, start_response)

    server = make_server(IP[role], 443, application, threaded=True,
                         request_handler=QuietHandler, ssl_context=context, fd=fd)
    os.close(fd)
    print(f"[{role.upper()}] Ready at https://{role}.example.com", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]))
