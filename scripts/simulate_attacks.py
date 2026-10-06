"""Controlled attack simulation against a LOCAL SentinelStack instance.

Sends SQL injection, XSS, path traversal and brute-force requests so that the
detection -> logging -> dashboard path can be demonstrated live. Only targets
localhost by default; never point this at systems you do not own.

Usage: python scripts/simulate_attacks.py [--base http://127.0.0.1:5000]
"""
import argparse
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

ATTACKS = [
    ("SQL injection (tautology)", "/employees?q=" + urllib.parse.quote("' OR 1=1 --")),
    ("SQL injection (UNION)", "/employees?q=" + urllib.parse.quote("x' UNION SELECT username, password_hash FROM users--")),
    ("SQL injection (time-based)", "/api/v1/employees?page=" + urllib.parse.quote("1 AND SLEEP(5)")),
    ("XSS (script tag)", "/employees?q=" + urllib.parse.quote("<script>alert(document.cookie)</script>")),
    ("Path traversal", "/employees?file=" + urllib.parse.quote("../../../../etc/passwd")),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--username", default="administrator")
    args = parser.parse_args()
    host = urllib.parse.urlparse(args.base).hostname
    if host not in {"127.0.0.1", "localhost"}:
        sys.exit("Refusing to attack a non-local host.")

    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    print("== Injection / XSS / traversal ==")
    for name, path in ATTACKS:
        try:
            resp = opener.open(args.base + path, timeout=10)
            print(f"  [!] {name:<28} -> {resp.status} (NOT blocked)")
        except urllib.error.HTTPError as err:
            verdict = "BLOCKED" if err.code == 403 else f"HTTP {err.code}"
            print(f"  [+] {name:<28} -> {verdict}")

    print("== Brute force (6 wrong passwords) ==")
    for attempt in range(1, 7):
        try:
            page = opener.open(args.base + "/login", timeout=10).read().decode()
        except urllib.error.HTTPError as err:
            # Behind Nginx the login endpoint is rate-limited before the app even sees the request.
            print(f"  attempt {attempt}: HTTP {err.code} (RATE-LIMITED by Nginx)")
            continue
        token = re.search(r'name="csrf_token" type="hidden" value="([^"]+)"', page)
        data = urllib.parse.urlencode({
            "csrf_token": token.group(1) if token else "",
            "username": args.username,
            "password": f"wrong-guess-{attempt}",
        }).encode()
        try:
            resp = opener.open(args.base + "/login", data=data, timeout=10)
            print(f"  attempt {attempt}: HTTP {resp.status} (rejected)")
        except urllib.error.HTTPError as err:
            body = err.read().decode(errors="replace")
            if err.code == 429 and "Too many failed attempts" in body:
                verdict = "(LOCKED OUT by app)"
            elif err.code == 429:
                verdict = "(RATE-LIMITED by Nginx)"
            else:
                verdict = ""
            print(f"  attempt {attempt}: HTTP {err.code} {verdict}")
    print("Done - open /security to see the events.")


if __name__ == "__main__":
    main()
