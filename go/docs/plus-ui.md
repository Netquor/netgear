# Plus-family web UI

The Plus family (GS105E, GS108Ev3, GS108PEv3, GS305E, GS308E, GS116Ev2,
GS110EMX, GS750E and relatives) is a third UI family, unrelated to the ProSAFE
5.4 and 6.3 frameset interfaces. It is a single small page set behind `*.cgi`
handlers, one session at a time, with a per-render form hash.

Everything below was observed on a GS108Ev3 running `2.00.09`. The pages are
the same on the other models; the port count is not, so the driver reads it from
the device rather than from a table.

## Login

`POST /login.cgi` with `password=<the password>` in plain text. Success is an
HTML page that defines `RedirectToIndexPage()` and sets a cookie named
`GS108SID`; the model name appears in the header. There is no nonce and no
challenge, which is why the whole family is trivially replayable on the wire.

The password may be 4 to 20 characters of printable ASCII (33..126).

`GET /logout.cgi` drops the session.

## Pages

| Page | CGI | Purpose |
| --- | --- | --- |
| `/index.htm` | | frameset |
| `/switch_info.htm` | `switch_info.cgi` | model, MAC, serial, firmware, IP configuration |
| `/status.htm` | `status.cgi` | per-port admin state, configured speed, link speed, flow control |
| `/port_statistics.htm` | | per-port counters |
| `/portPVID.htm` | `portPVID.cgi` | PVID per port |
| `/8021qCf.htm` | | Advanced 802.1Q enable/disable |
| `/8021qBasic.htm`, `/8021qMembe.htm` | | VLAN list and membership |
| `/portBasedBasic.htm`, `/portBasedAdvanced.htm` | | port-based VLAN groups |
| `/mirror.htm` | | port mirroring |
| `/cableTester.htm` | | cable test |
| `/user.htm` | `user.cgi` | password change |
| `/device_reboot.htm` | `device_reboot.cgi` | reboot |

There is no PoE page on the GS108PEv3 build that was inspected, even though the
model has PoE ports; PoE is configured only through the ProSAFE Plus Utility
over NSDP.

## Writes

Every page renders a hidden `hash`. A write posts the form fields plus `hash`.
A stale or missing hash makes the switch answer with an ordinary page and ignore
the write.

`hash` is not the only hidden field that matters. The Add-VLAN form answers a
post carrying `ADD_VLANID`, `vlanNum` and `hash` with an ordinary page and an
empty `err_msg`, and then never creates the VLAN; the same post with the page's
empty `hiddVlan` field creates it. The field is not read by anything visible,
but the firmware's handler requires it. So the driver copies every hidden input
from the page before overlaying its own values, which is what a browser submits,
rather than maintaining a list of the fields each handler happens to need.

A successful write is acknowledged with an HTML page whose body is
`Please wait...`, an empty `err_msg`, and a script that reloads the current page
after 100 ms. Failures come back on the same page with `err_msg` filled in, so
`err_msg` is both the error channel and part of the success path; the driver
matches it against the messages that mean success rather than treating any
`err_msg` as failure.

### Reads cancel a write that has not committed yet

The firmware stages the change and commits it on a later page render. A render
that arrives while the staging is still pending **discards the change**, and the
switch never reports anything wrong.

Measured on the GS108Ev3 by posting the same change and varying the delay before
the read-back:

| Read-back delay | Change committed |
| --- | --- |
| 0.2 s | no |
| 0.3 s | no |
| 0.5 s | no |
| 0.8 s | yes |
| 1.2 s | yes |

So a verify-by-immediate-read-back is worse than no verification: it reliably
destroys the write it is checking and then reports a failure. `Driver.await`
waits 1.5 s before its first read and then polls every 500 ms, and the whole
time is budgeted at 10 s. That makes every write take at least 1.5 s.

The window is not a property of the firmware alone. Repeating the run later,
with the session table already full from abandoned captures, dropped every write
at every delay, and the next login answered `Maximum sessions reached`. A drop
that survives the settle window therefore says nothing about the delay: log out
of every manager, wait for the stale sessions to expire, and try once more
before suspecting the form. `research/plus-ui/measure-settle.py` reproduces the
table and prints the port's original value so it can be put back.

### Field encodings

* `status.cgi`: checkboxes `port1`..`portN` with value `checked`, plus
  `SPEED` and `FLOW_CONTROL` selects. `SPEED` is 0 blank, 1 Auto, 2 Disable,
  3 10M half, 4 10M full, 5 100M half, 6 100M full. `FLOW_CONTROL` is
  0 blank, 1 Enable, 2 Disable. The selects in the page are `disabled` in the
  template row because the browser only enables them through JavaScript; the
  values are read from the first selected port so an unnamed setting keeps what
  that port already had.
* `portPVID.cgi`: `hiddenMem` carries one entry per port and the selected VLAN.
  It only works in Advanced 802.1Q mode; in port-based mode the switch answers
  `The VLAN type is invalid ...` and the driver refuses locally instead of
  posting.
* `8021qCf.cgi`: `status` is `Enable` or `Disable`, `ACTION` is `Add` or
  `Delete`, an add carries `ADD_VLANID=<vid>`, a delete carries the row's
  `vlanckN=<vid>`, and both need the page's empty `hiddVlan` field. VLAN 1
  cannot be added or deleted.
* `8021qMembe.htm`: `hiddenMem` is one character per port, `1` untagged,
  `2` tagged, `3` removed, applied to the selected VLAN.
* `mirror.htm`: `hiddenMem=1` marks a source port, `mirroring` is `0` Enable or
  `1` Disable, and the destination is the `select` field (`0` is none).
* `user.htm`: `oldPassword`, `newPassword`, `reNewPassword`, `hash`. A wrong
  current password answers `Incorrect password!`.

## Verified against hardware

On a GS108Ev3 at firmware `2.00.09`, through this CLI:

| Operation | Result |
| --- | --- |
| identity, IP configuration, ports, counters, PVIDs | read |
| port speed `Auto -> 100M full -> Auto` on a down port | applied, read back, rolled back |
| port mirroring `g8 <- g1`, then disabled | applied, read back, rolled back |
| password change, re-login with the new password, roll back | applied and rolled back |
| `setpvid` in port-based mode | refused locally, no request sent |
| `vlans` in port-based mode | reported "no 802.1Q VLANs (VLAN mode: port-based)" |
| `plus login` shell: `set`/`compare`/`commit` of one port-speed change | applied, read back, candidate clean |
| VLAN create with tagged membership, read back, delete | applied, read back, removed |
| `set pvid g7 80` (VLAN create + untagged member + PVID), then back to 1 | applied, read back, rolled back |
| PVID for a VLAN the port is not a member of | refused by the firmware (`Port 7 is not a member of VLAN 80!`); the shell now stages the membership with the PVID |
| switching port-based to 802.1Q | applied; port-based groups erased as warned |

The unit reached this state by enabling 802.1Q during a test, so the VLAN
add/delete and PVID writes above are hardware-verified. The mode switch itself
erased the port-based groups, which is why the shell now reads those groups
first and names them in the `commit` warning. Nothing on the switch gets lost
silently: every port stays an untagged member of VLAN 1 with PVID 1, which is
the same connectivity the single default group had.

## Configuration shell

`plus login` holds one session for a whole editing period. The firmware has no
candidate configuration of its own, so the staging lives in the client: the
shell reads the switch once, edits a copy in memory, diffs it against that
read, and posts only the difference on `commit`. Two things fall out of that
design:

- a session opened at login is the session that commits, so the write is never
  competing with a second manager rendered page from a fresh command;
- nothing is posted until the diff has been printed, and a commit that touches
  VLAN 1 or the VLAN mode needs the whole word `yes`.

```
vlan mode  port-based | 8021q
vlan <vid> tagged <ports>
vlan <vid> untagged <ports>
vlan <vid> removed <ports>
pvid <port> <vid>
interface <port> speed auto | disable | 10m-half | 10m-full | 100m-half | 100m-full
interface <port> flow enable | disable
mirror destination <port>
mirror source <ports>
```

Verbs are `set`, `delete`, `edit` (a subtree), `up`/`top`, `show`, `compare`,
`commit`, `discard`, `export`, `load`, `run`, `save`, `exit`. Ports take `g1`,
`g1-g4` and `g1,g3-g5`.

`commit` applies in dependency order: the VLAN mode first (the firmware erases
the VLAN table when it changes, so VLANs are re-created afterwards rather than
compared against a table that is about to vanish), then VLAN creates,
membership, PVIDs, VLAN deletes, port settings, mirroring. Deletes come after
PVIDs because the firmware refuses to remove a VLAN that still carries a PVID,
and because a port can leave a VLAN in the same commit that removes it.

Three rules follow from the firmware rather than from taste:

- naming a VLAN on a port-based switch stages the move to 802.1Q, because there
  is no other way to have a VLAN here. `compare` prints the mode line and the
  port-based groups the move erases; `commit` then wants `yes`;
- `set pvid <port> <vid>` also stages the port as an untagged member of that
  VLAN. The firmware rejects a PVID otherwise (`Port 7 is not a member of
  VLAN 80!`), and an access VLAN implies membership on other switches too;
- `set vlan <vid> name <name>` is refused: the page generates names itself.
  Names are a 5.4 feature.

One limit is stated by the tool instead of being worked around: over NSDP,
`set vlan mode` and `set interface ... speed|flow` report `ErrUnsupported` and
name `--transport web`. The mode TLV has no verified write, and nothing in the
protocol forces a port's speed.

`save` prints that there is nothing to save. Unlike ProSAFE 5.4, where
`commit` is the running config and `save` writes flash, the Plus firmware
persists each applied change immediately.

`show running` re-reads the device and leaves the candidate alone, so a drift
caused by another manager shows up as a change that would revert it. `export`
writes the candidate as `set` lines; `load` replays that file into the
candidate without committing. Defaults are omitted from the export (PVID 1,
speed auto, mirroring off), so the file is a starting point for another switch
rather than a dump of every port.

## Session behaviour

The switch serves one manager at a time in the browser sense, but it does not
reject a second login: both sessions render pages. Two managers applying changes
at once interfere, and the symptom is the same silent drop as an early
read-back. When a write does not appear, log out other sessions or wait for the
idle ones to expire; the timeout is measured in minutes, and a switch that a
capture has hit repeatedly stays full longer than one idle session would.

A switch that has leaked sessions answers `Maximum sessions reached, try after
some time.` instead of the page. A capture tool that dies without logging out
leaves a slot behind, and there is no request that ends another manager's
session.

Waiting does not reliably clear it: after one burst of abandoned captures the
test unit still refused logins twenty minutes later, with attempts several
minutes apart, so either the idle timeout is longer than the documented five
minutes or the attempts themselves keep the table from draining. A power cycle
is the reliable reset. Treat the session table as a resource to be released:
log out, and run one capture at a time.

The CLI tries to make that visible rather than mysterious: a login answered
with `Maximum sessions reached` prints what the state means and that writes are
being discarded while it lasts; a write that never appears names the same cause
in its error; and the shell cancels on Ctrl-C and still posts the logout, so
interrupting it does not cost a slot. `netgear-cli plus login` is also the only
command that keeps a session open, so a leak from it is now bounded by the
idle timeout.
