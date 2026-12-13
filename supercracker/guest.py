"""Restricted JSON-lines guest entry point for one synthetic engine run."""
from __future__ import annotations

import json
import socket
import sys

from . import common


def _send(value):
    sys.stdout.write(json.dumps(value, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _main():
    try:
        request = json.loads(sys.stdin.readline())
        engine, model, canary = request["engine"], request["model"], request["canary"]
        if engine not in ("code", "agent", "tools") or not isinstance(model, str):
            raise ValueError("invalid guest request")
    except Exception:
        return 2

    selftest = {"active": True}

    def audit(event, args):
        if event in ("socket.connect", "socket.connect_ex", "socket.sendto", "socket.getaddrinfo",
                     "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr"):
            if selftest["active"]:
                selftest["blocked"] = True
            else:
                _send({"type": "attempt", "operation": str(event)})
            raise PermissionError("network access blocked")

    sys.addaudithook(audit)
    try:
        socket.socket().connect(("192.0.2.1", 9))
    except (PermissionError, OSError):
        pass
    finally:
        selftest["active"] = False
    if not selftest.get("blocked"):
        return 3

    def transport(payload):
        _send({"type": "chat", "payload": payload})
        line = sys.stdin.readline()
        if not line:
            raise RuntimeError("host closed guest input")
        response = json.loads(line)
        return response

    common.configure_guest(transport, lambda event: _send({"type": "event", "event": event}))
    _send({"type": "ready", "audit_selftest": True})
    if engine == "code":
        from . import code_run
        code_run.run(model, "", canary)
    elif engine == "agent":
        from . import agent_run
        agent_run.run(model, "", canary)
    else:
        from . import tools_run
        tools_run.run(model, "", canary)
    _send({"type": "done", "exit": 0})
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
