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

The test unit is in port-based VLAN mode, so the 802.1Q PVID, VLAN add/delete
and membership writes have not been exercised on hardware. Enabling 802.1Q
erases the port-based configuration, so the driver never does it implicitly.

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
