"""Bind fixed loopback ports. Drop privileges before loading any application code."""
import os
import pwd
import signal
import socket
import subprocess
import sys
import time

# Launched with /usr/bin/python3 -I -S to isolate standard library imports.
addresses = {"idp": "127.0.0.10", "sp": "127.0.0.11"}
sockets = {}
for role, ip in addresses.items():
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((ip, 443))
        sock.listen(32)
    except OSError as exc:
        sys.exit(f"Cannot bind {ip}:443 ({exc}). Check README.md.")
    sockets[role] = sock

if os.geteuid() == 0:
    uid = int(os.environ.get("SUDO_UID", "0"))
    if not uid:
        sys.exit("Start the lab as your normal Kali user.")
    account = pwd.getpwuid(uid)
    os.initgroups(account.pw_name, account.pw_gid)
    os.setgid(account.pw_gid)
    os.setuid(uid)
    os.environ.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name)

os.umask(0o077)
children = []


def shutdown(*_):
    raise KeyboardInterrupt


signal.signal(signal.SIGTERM, shutdown)
try:
    for role, sock in sockets.items():
        fd = sock.fileno()
        cmd = [".venv/bin/python", "serve.py", role, str(fd)]
        children.append(subprocess.Popen(cmd, pass_fds=(fd,), start_new_session=True))
        sock.close()
    while all(child.poll() is None for child in children):
        time.sleep(0.3)
    sys.exit("One service exited. Check the error above.")
except KeyboardInterrupt:
    print("\nStopping both services.")
finally:
    for child in children:
        if child.poll() is None:
            child.terminate()
    for child in children:
        child.wait()
