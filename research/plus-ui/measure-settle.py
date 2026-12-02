#!/usr/bin/env python3
"""Measure how long a Plus switch needs before a read-back stops cancelling a write.

The firmware stages a configuration change and commits it on a later page
render. A render that arrives while the staging is still pending discards the
change silently: the switch answers the Apply with the same "Please wait..."
page either way, so the only way to see it is to read the value back.

That makes the obvious verification - post, then read immediately - actively
wrong. This script reproduces the table in ../../go/docs/plus-ui.md.

    python3 measure-settle.py --host 192.0.2.10 --port g3

It toggles one port's configured speed between two values and, for each delay,
reports whether the change survived. The port's original setting is restored at
the end, including if the run is interrupted.

Pick a port with nothing plugged into it. A speed change on a live link drops
the link.
"""

import argparse
import http.cookiejar
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SPEEDS = {0: "blank", 1: "Auto", 2: "Disable", 3: "10M Half", 4: "10M Full", 5: "100M Half", 6: "100M Full"}


class Switch:
    def __init__(self, base, password, timeout):
        self.base = base
        self.password = password
        self.timeout = timeout
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )

    def fetch(self, path, data=None):
        url = self.base + path
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method="POST" if body else "GET")
        req.add_header("User-Agent", "netgear-research/0.1")
        try:
            resp = self.opener.open(req, timeout=self.timeout)
            return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except Exception as e:  # noqa: BLE001 - the switch drops connections
            print(f"  {path}: {e}", file=sys.stderr)
            return 0, b""

    def status_page(self):
        _, body = self.fetch("status.htm")
        return body.decode("latin-1", errors="replace")

    def port_row(self, n):
        """Return (admin state, speed id, flow id) for one port."""
        text = self.status_page()
        row = re.search(
            r'<tr class="portID">(?:(?!</tr>).)*?name="port%d".*?</tr>' % n,
            text,
            re.S,
        )
        if not row:
            raise SystemExit(f"port {n} not found on status.htm")
        selects = re.findall(
            r'<td[^>]*sel="select">([^<]*)<input[^>]*value="(\d+)"', row.group(0)
        )
        if len(selects) < 2:
            raise SystemExit(f"could not parse the selects for port {n}")
        return int(selects[0][1]), int(selects[1][1])

    def hash(self):
        text = self.status_page()
        m = re.search(r"name=['\"]hash['\"][^>]*value=['\"]([^'\"]*)", text)
        if not m:
            raise SystemExit("no form hash on status.htm: the session expired")
        return m.group(1)

    def post_speed(self, n, speed, flow):
        h = self.hash()
        values = {
            "hash": h,
            f"port{n}": "checked",
            "SPEED": str(speed),
            "FLOW_CONTROL": str(flow),
        }
        status, body = self.fetch("status.cgi", values)
        text = body.decode("latin-1", errors="replace")
        m = re.search(r"err_msg[^>]*value='([^']*)'", text)
        return status, (m.group(1) if m else "")


def normalise(host):
    if "://" not in host:
        host = "http://" + host
    return host if host.endswith("/") else host + "/"


def main():
    ap = argparse.ArgumentParser(
        description="Reproduce the Plus write-settle measurements."
    )
    ap.add_argument("--host", required=True)
    ap.add_argument("--password", default="")
    ap.add_argument("--password-env", default="NETGEAR_PASSWORD")
    ap.add_argument("--port", type=int, required=True, help="a port with nothing plugged in")
    ap.add_argument(
        "--delays",
        default="0.2,0.3,0.5,0.8,1.2",
        help="comma-separated delays in seconds (default: %(default)s)",
    )
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()

    password = args.password or os.environ.get(args.password_env, "")
    if not password:
        raise SystemExit(f"no password: pass --password or set ${args.password_env}")

    sw = Switch(normalise(args.host), password, args.timeout)
    _, body = sw.fetch("login.cgi", {"password": password})
    if "RedirectToIndexPage" not in body.decode("latin-1", errors="replace"):
        raise SystemExit("login failed: check the password, or wait out the session limit")

    original, flow = sw.port_row(args.port)
    print(f"port {args.port}: speed={SPEEDS.get(original, original)} flow={flow}")
    print("restoring this value when the run ends\n")
    state = "not restored"

    try:
        print(f"{'delay':>7}  {'wrote':<12} {'read back':<12} committed")
        for delay in [float(d) for d in args.delays.split(",")]:
            before, _ = sw.port_row(args.port)
            target = 1 if before == 6 else 6
            sw.post_speed(args.port, target, flow)
            time.sleep(delay)
            after, _ = sw.port_row(args.port)
            print(
                f"{delay:>7.1f}  {SPEEDS[target]:<12} {SPEEDS.get(after, after):<12} "
                f"{'yes' if after == target else 'no'}"
            )
            # Give the switch time to settle before the next iteration so the
            # previous write cannot be cancelled by this one's first read.
            time.sleep(2.0)
    finally:
        # A write this late is safe: nothing reads back immediately.
        try:
            sw.port_row(args.port)
            sw.post_speed(args.port, original, flow)
            time.sleep(2.0)
            now, _ = sw.port_row(args.port)
            state = "restored" if now == original else f"FAILED, port is {SPEEDS.get(now, now)}"
            print(f"\nport {args.port}: {state}")
        finally:
            sw.fetch("logout.cgi")

    if not state.endswith("restored"):
        sys.exit(1)


if __name__ == "__main__":
    main()
