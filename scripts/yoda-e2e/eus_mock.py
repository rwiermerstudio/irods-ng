"""Stand-in for Yoda's External User Service (yoda-external-user-service) API.

The ruleset calls POST /api/user/add when a group manager adds an external user
(uuGroupUserAdd -> rule_group_provision_external_user); the real service then
mails the user an invitation to set a password. Yoda's development VMs run the
real service; this test only needs the API to accept the request, so it answers
like the service does for a new user (201) and logs what it received.
Run with gunicorn: eus_mock:app
"""
from __future__ import annotations

import json
import sys

USERS: set[str] = set()


def app(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET")
    path = environ.get("PATH_INFO", "")
    body = b""
    if method == "POST":
        try:
            n = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            n = 0
        body = environ["wsgi.input"].read(n)
    print(f"[eus-mock] {method} {path} {body[:200]!r}", file=sys.stderr, flush=True)
    if method == "POST" and path == "/api/user/add":
        if not environ.get("HTTP_X_YODA_EXTERNAL_USER_SECRET"):
            start_response("401 Unauthorized", [("Content-Type", "text/plain")])
            return [b"missing secret"]
        try:
            user = json.loads(body or b"{}").get("username", "")
        except ValueError:
            user = ""
        if not user:
            start_response("400 Bad Request", [("Content-Type", "text/plain")])
            return [b"missing username"]
        status = "409 Conflict" if user in USERS else "201 Created"
        USERS.add(user)
        start_response(status, [("Content-Type", "text/plain")])
        return [b"ok"]
    if method == "POST" and path == "/api/user/delete":
        start_response("204 No Content", [])
        return [b""]
    start_response("404 Not Found", [("Content-Type", "text/plain")])
    return [b"not found"]
