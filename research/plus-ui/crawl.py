#!/usr/bin/env python3
"""Capture the Plus-family web UI from a switch you own.

The driver in ../../go/internal/plus was written by reading the pages this
script saves, so running it against your own switch is the fastest way to
reproduce that work or to work out what a new model does differently.

    python3 crawl.py --host 192.0.2.10 --out capture/
    python3 crawl.py --host 192.0.2.10 --out capture/ --password-env SWITCH_PW

What it saves, under --out:

    login_response.html     the reply to the login POST
    pages/status.htm ...    one file per page, named after the path
    pages/js/*.js           the scripts the pages reference
    index.txt               path, status and size for every fetch

Passwords never appear in the output. The capture does contain whatever the
switch reports about itself (name, MAC, serial, IP configuration) and, for the
neighbouring pages, the MAC addresses of attached devices, so treat --out as
private and keep it out of version control.

Only run this against a switch you administer. It logs in, reads pages and logs
out; it changes no configuration.
"""

import argparse
import http.cookiejar
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

# Every page the Plus firmware serves, in menu order. A model that does not
# have one of these answers 404 or an error page, which is itself worth
# recording: it is how you tell a GS108Ev3 from a GS110EMX.
PAGES = [
    "switch_info.htm",
    "status.htm",
    "port_statistics.htm",
    "mirror.htm",
    "cableTester.htm",
    "igmp.htm",
    "portBasedBasic.htm",
    "portBasedAdvanced.htm",
    "8021qBasic.htm",
    "8021qCf.htm",
    "8021qMembe.htm",
    "portPVID.htm",
    "qos.htm",
    "rateLimit.htm",
    "broadCastFilter.htm",
    "loop_detection.htm",
    "plus_utility.htm",
    "user.htm",
    "device_reboot.htm",
    "backup_conf.htm",
    "restore_conf.htm",
    "fwug.htm",
    "registration.htm",
    "getstatus.htm?guid=1",
]

# Scripts the firmware loads on every page; they are shared, so they are
# fetched once by name and reused.
SKIP_JS = {"frame.js", "function.js", "login.js"}


class Switch:
    def __init__(self, host, password, timeout, insecure=False):
        self.base = normalise(host)
        self.password = password
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if insecure:
            import ssl

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)

    def fetch(self, path, data=None):
        url = self.base + path.lstrip("/")
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(
            url, data=body, method="POST" if body is not None else "GET"
        )
        req.add_header("User-Agent", "netgear-research/0.1")
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except Exception as e:  # noqa: BLE001 - report and keep going
            return 0, str(e).encode()

    def login(self):
        status, body = self.fetch("login.cgi", {"password": self.password})
        text = body.decode("latin-1", errors="replace")
        if "RedirectToIndexPage" not in text:
            hint = "check the password"
            if "Maximum sessions" in text:
                hint = "the switch is out of sessions; wait five minutes"
            raise SystemExit(f"login failed (HTTP {status}): {hint}")
        return status, body

    def logout(self):
        self.fetch("logout.cgi")


def normalise(host):
    if "://" not in host:
        host = "http://" + host
    if not host.endswith("/"):
        host += "/"
    return host


def safe_name(path):
    return path.replace("/", "_").replace("?", "_Q_").replace("=", "_")


def save(outdir, name, body):
    dest = os.path.join(outdir, name)
    os.makedirs(os.path.dirname(dest), exist_ok=True) if os.path.dirname(dest) else None
    with open(dest, "wb") as f:
        f.write(body)


def main():
    ap = argparse.ArgumentParser(
        description="Capture a Plus-family switch's web UI for protocol research."
    )
    ap.add_argument("--host", required=True, help="switch address, e.g. 192.0.2.10")
    ap.add_argument("--password", default="", help="administrator password")
    ap.add_argument(
        "--password-env",
        default="NETGEAR_PASSWORD",
        help="environment variable to read the password from (default: %(default)s)",
    )
    ap.add_argument("--out", required=True, help="directory to write the capture to")
    ap.add_argument("--timeout", type=float, default=25.0, help="per-request timeout")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification")
    ap.add_argument(
        "--delay",
        type=float,
        default=0.4,
        help="pause between requests; the switch is slow and drops sessions",
    )
    args = ap.parse_args()

    password = args.password or os.environ.get(args.password_env, "")
    if not password:
        raise SystemExit(
            f"no password: pass --password or set ${args.password_env}"
        )

    sw = Switch(args.host, password, args.timeout, args.insecure)
    status, body = sw.login()
    save(args.out, "login_response.html", body)
    print(f"login {status} ({len(body)} bytes)")

    index = []
    seen_js = set()
    for page in PAGES:
        status, body = sw.fetch(page)
        save(args.out, os.path.join("pages", safe_name(page)), body)
        index.append(f"{page}\t{status}\t{len(body)}")
        print(f"  {page:26} {status} {len(body):6}")
        text = body.decode("latin-1", errors="replace")
        for js in re.findall(r'src\s*=\s*["\']([^"\']+\.js[^"\']*)["\']', text, re.I):
            if js.startswith("http") or js in SKIP_JS or js in seen_js:
                continue
            seen_js.add(js)
            status, body = sw.fetch(js)
            save(args.out, os.path.join("pages", "js", safe_name(js)), body)
            index.append(f"{js}\t{status}\t{len(body)}")
            print(f"    js {js:22} {status} {len(body):6}")
        if args.delay:
            import time

            time.sleep(args.delay)

    sw.logout()
    with open(os.path.join(args.out, "index.txt"), "w") as f:
        f.write("path\tstatus\tbytes\n")
        f.write("\n".join(index) + "\n")
    print(f"wrote {len(index)} responses to {args.out}")


if __name__ == "__main__":
    main()
