#!/usr/bin/env python3
"""Portal smoke test: gate, native login as rods, and two ruleset-backed API calls."""
import re, sys, json, requests, urllib3
urllib3.disable_warnings()
base = sys.argv[1]; pw = open(sys.argv[2]).read().strip()
s = requests.Session(); s.verify = False
def tok(r): return re.search(r'csrf_token[^>]*value="([^"]+)"', r.text).group(1)
def post(path, data):
    return s.post(base + path, data=data, headers={"Referer": base + path})
r = s.get(base + "/user/gate")
r = post("/user/gate", {"csrf_token": tok(r), "username": "rods"}); print("gate ->", r.url)
r = post("/user/login", {"csrf_token": tok(r), "username": "rods", "password": pw}); print("login ->", r.status_code, r.url)
r = s.get(base + "/research/"); print("research", r.status_code, r.url)
t = re.search(r"tokenValue: '([^']+)'", r.text) or re.search(r"csrf_token\s*[=:]\s*['\"]([^'\"]+)", r.text) or re.search(r'csrf_token[^>]*value="([^"]+)"', r.text) or re.search(r'name="csrf-token" content="([^"]+)"', r.text)
r = s.post(base + "/api/browse_folder", data={"data": json.dumps({"coll": "/tempZone/home"}), "csrf_token": t.group(1)}, headers={"Referer": base + "/research/"})
print("api", r.status_code, r.text[:500])
r = s.post(base + "/api/settings_load", data={"data": "{}", "csrf_token": t.group(1)}, headers={"Referer": base + "/"})
print("api2", r.status_code, r.text[:300])
