# Plus-family switches: how they are managed

The Plus family is the cheap end of NETGEAR's smart switches: GS105E, GS108Ev3,
GS108PEv3, GS308E, GS110EMX, XS508M and relatives. They ship with three control
planes, and each one behaves differently:

| Plane | How | Used for |
|---|---|---|
| Web UI | `login.cgi`, then one `.cgi` per form, per-session `hash` | everything the browser does |
| NSDP | binary UDP to port 63322, replies from 63321 | everything the vendor utility does |
| Cable diagnostics | `ws://<switch>:8080/Frontend` | cable test, only on some models |

The web UI and NSDP are independent: NSDP works with the web session table full,
and the web UI works with NSDP blocked. The vendor's own ProSAFE Plus Utility
uses only NSDP (see `plus-utility-notes.md`).

`../../go/docs/plus-ui.md` is the reference for the page map, the field
encodings and what has been verified on hardware. It is the document the driver
was written against. This directory holds the material that is not in it.

## The two hard parts

**Writes are asynchronous, and a read can cancel them.** A form POST is answered
with a `Please wait...` page before the change is applied, and the switch drops
the change if a page render arrives while it is still staging. The same
acknowledgement page is returned whether the write will stick or not, so the only
way to know is to read the value back after a delay. `measure-settle.py`
reproduces the measurement; the driver waits 1.5 s before its first read.

The delay is not a guarantee. When the switch is at its session limit or another
manager is applying a change at the same moment, writes are dropped at any
delay, and the symptom is identical. If a verified write reports "kept the old
value", log out everywhere and try again in five minutes before suspecting the
driver.

**There is one session table, and it is small.** A second login does not evict
the first; both work, and both write. Stale sessions hold a slot until they idle
out after about five minutes, after which login answers
`Maximum sessions reached, try after some time.` A capture tool that crashes
leaves one behind, so always log out.

## Reproducing a capture

```console
$ python3 crawl.py --host 192.0.2.10 --out capture/
$ grep -c . capture/index.txt
```

`crawl.py` logs in, fetches the 24 pages in menu order plus every script they
reference, writes `index.txt` with path, status and size, and logs out. A model
that lacks a page answers 404 or an empty stub, and that difference is how you
tell a GS108Ev3 from a GS110EMX without a model table.

The capture contains whatever the switch says about itself, including its name,
MAC, serial and the MACs of attached devices. Treat the output directory as
private; the `.gitignore` here ignores `capture/`.

Then, before writing a driver against it, measure the settle window:

```console
$ python3 measure-settle.py --host 192.0.2.10 --port 3
```

That toggles one port's configured speed, reports whether each delay committed,
and restores the original value. Pick a port with nothing plugged in: a speed
change drops a live link.

## What the pages look like

Every page is a full HTML document with a form per action, latin-1, no JSON
anywhere, and a hidden `hash` field:

```html
<input type="hidden" name="hash" id="hash" value="22955">
```

The hash is per session and changes; posting without the current one is silently
ignored, which looks exactly like a dropped write. The driver re-reads the page
before every POST for this reason.

Reads and writes are the same page. `status.htm` renders the port table and
`status.cgi` accepts it; the read is a `GET` and the write is a form-encoded
`POST` of the whole row set, with a checkbox per port:

```
port1=checked&port3=checked&SPEED=6&FLOW_CONTROL=2&hash=22955
```

`SPEED` is per the *whole post*, not per port, so a batch can only share one
speed. That is the firmware's design, not an omission here.

## Models

The model list recovered from the utility's UI is 27 entries and is in
`plus-utility-notes.md`. It is not used as a support matrix: the port count comes
from the device, the page set is nearly identical across models, and the
differences (PoE pages, 10G ports, the SFP pages) are visible in the capture. A
model is "supported" once someone has run the driver against it, which is what
`../../go/internal/manifest/manifest.json` records, and why the Plus family has
no profile entry there.

## Safety

Only run the capture tools against a switch you administer. `crawl.py` reads
pages and logs out, and changes nothing. `measure-settle.py` changes one port's
speed and restores it. Neither is safe to point at a switch belonging to someone
else, and neither should be run two at a time.
