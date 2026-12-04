# netgear-cli

A native Go management CLI for NETGEAR switches. It talks to the switch's own
web interface, builds its command set from a model manifest, and never needs a
cloud account.

The project started from a working Python client for a GS108Tv2 and a captured
map of 163 pages of the ProSAFE UI. This tree is the Go rewrite.

## Status

| Area | State |
| --- | --- |
| NSDP discovery | working; `netgear-cli discover` |
| Model manifest | schema, validation, embedded copy, fetch/cache helpers |
| HTML reader | tolerant form/table parser for the 1990s pages |
| ProSAFE 5.4 driver | identity, ports, VLANs, PVID, PoE, cable test, counters, LLDP/FDB/ARP, `save`, `reboot` |
| REST proxy | working; `netgear-cli serve` |
| ProSAFE 6.3 grid driver | page map verified, write encoder pending |
| Plus family (web UI) | reads plus port speed, switch-admin mirroring, password and reboot, all verified on hardware |
| Configuration shell | `plus login`: staged edits, `compare`, `commit`; verified on hardware |
| Plus family (NSDP) | same reads, plus PVID/VLAN/mirroring writes and password; experimental, see below |
| SNMP | not started |

Live on a GS108Tv2 (5.4.2.30) and a GS110TPv2 (5.4.2.18): identity, ports,
VLANs, PVID read/write, membership read/write, PoE read, PoE admin set, PoE
traps, PoE power cycle, `save`. The write paths for port settings, system
identity, VLAN create/delete and reboot follow the page's own JavaScript and
are covered by a fake switch; they were added after the test unit dropped off
the network, so they are not yet advertised in the manifest.

A GS108Ev3 running `2.00.09` was exercised end to end over its web interface:
reads, port speed `Auto -> 100M full -> Auto`, port mirroring on and off, a
password change with a re-login and a rollback, a reboot that came back on
the same address, and the configuration shell creating and deleting a VLAN,
setting and clearing a PVID, and switching the unit from port-based to 802.1Q
VLANs. That last test also established what the warning is for: the mode change
erases the port-based groups. Details in [docs/plus-ui.md](docs/plus-ui.md).

The NSDP client has been exercised against a simulated switch only: it is a
layer-2 protocol, and the switches available for testing were reachable only
through a router.

## Build and run

Install it on your `PATH`:

```console
$ go install github.com/Netquor/netgear/go/cmd/netgear-cli@latest
$ export PATH="$PATH:$(go env GOPATH)/bin"   # if that directory is not on it already
$ netgear-cli version
```

`go install ./cmd/netgear-cli` from a checkout does the same with the working
tree. Otherwise build beside the source:

```console
$ go test ./...
$ go build -o netgear-cli ./cmd/netgear-cli
$ ./netgear-cli discover
```

`discover` sends an NSDP read request to the local segment. It prints a table
by default and JSON with `--json`. Use `--interface` on a multi-homed host and
`--unicast` when the switch is behind a router.

Every other command needs an address:

```console
$ export NETGEAR_PASSWORD=...          # or pass --password, or let it prompt
$ ./netgear-cli info  --host 192.0.2.10
$ ./netgear-cli ports --host 192.0.2.10 --json
$ ./netgear-cli poe   --host 192.0.2.10 --port g1,g2
$ ./netgear-cli neighbors --host 192.0.2.10
$ ./netgear-cli macs  --host 192.0.2.10 --vlan 10
$ ./netgear-cli arp   --host 192.0.2.10
$ ./netgear-cli cabletest --host 192.0.2.10 --port g1
$ ./netgear-cli stats --host 192.0.2.10 --port g1 --counter "Octets Received"
$ ./netgear-cli vlan  list    --host 192.0.2.10
$ ./netgear-cli vlan  members --host 192.0.2.10 --vlan 10 --port g1,g2
$ ./netgear-cli vlan  set     --host 192.0.2.10 --vlan 10 --port g1-g4 --state tagged
$ ./netgear-cli vlan  add     --host 192.0.2.10 --vlan 10 --name office
$ ./netgear-cli vlan  delete  --host 192.0.2.10 --vlan 10
$ ./netgear-cli pvid  show    --host 192.0.2.10 --port g1,g2
$ ./netgear-cli pvid  set     --host 192.0.2.10 --port g1-g4 --native 10 --admit vlan
$ ./netgear-cli ports set     --host 192.0.2.10 --port g8 --admin disable
$ ./netgear-cli info  set     --host 192.0.2.10 --name core-switch --location "rack 4"
$ ./netgear-cli poe   set     --host 192.0.2.10 --port g8 --admin disable
$ ./netgear-cli poe   cycle   --host 192.0.2.10 --port g8 --wait 5s
$ ./netgear-cli poe   traps   --host 192.0.2.10 --state disable
$ ./netgear-cli save  --host 192.0.2.10 --yes
$ ./netgear-cli reboot --host 192.0.2.10 --yes
```

A change is applied to the running configuration and read back to confirm it
took; `save` is the separate step that writes it to NVRAM, exactly as in the UI.
`--no-verify` skips the read-back, which is only useful when debugging a driver.

`pvid set` keeps each port's current priority unless `--priority` is given: the
firmware rejects a batch whose priority field is blank. It also leaves columns
you did not name alone, so `--admit vlan` does not touch the PVID.

`ports set` only posts the columns named on the command line. That matters on
this firmware: the edit row always carries a browser-default admin/speed/trap
value, and replaying it would silently rewrite ports you only meant to describe.

`poe cycle` powers a port off, waits, and powers it back on. It refuses a port
that is administratively disabled and refuses one that is delivering power
unless `--force`, because the cycle reboots whatever is plugged in.

`reboot` asks the switch to restart and then polls until it answers. Pass
`--no-wait` to return immediately. Anything not written with `save --yes` is
lost.

## Plus-family switches

The Plus family (GS108Ev3, GS108PEv3, GS305E, GS308E and relatives) has its own
command group. It serves a small web UI and also answers NSDP, the binary UDP
protocol NETGEAR's own utility uses, so `--transport` picks between them and
`auto` tries NSDP first:

```console
$ ./netgear-cli plus info   --host 192.0.2.10
$ ./netgear-cli plus ports  --host 192.0.2.10 --transport nsdp
$ ./netgear-cli plus stats  --host 192.0.2.10
$ ./netgear-cli plus vlans  --host 192.0.2.10
$ ./netgear-cli plus pvids  --host 192.0.2.10
$ ./netgear-cli plus setpvid --host 192.0.2.10 --port g1-g4 --vid 10
$ ./netgear-cli plus setport --host 192.0.2.10 --port g3 --speed 100m-full
$ ./netgear-cli plus mirror --host 192.0.2.10
$ ./netgear-cli plus setmirror --host 192.0.2.10 --dest g8 --source g1
$ ./netgear-cli plus setmirror --host 192.0.2.10 --off
$ ./netgear-cli plus password --host 192.0.2.10 --new "$NEW_PASSWORD"
$ ./netgear-cli plus reboot --host 192.0.2.10
```

`plus setpvid` needs Advanced 802.1Q mode; the switch rejects the write in
port-based mode and the driver says so instead of posting a doomed request.
`plus password` takes the new value from `--new` or `$NETGEAR_NEW_PASSWORD` and
reads the old one the same way as every other command.

Every write is read back and reported as a failure if the switch kept the old
value, because this firmware answers a dropped write with the same page it
answers a good one. That read-back waits 1.5 s first: a render that arrives
while the change is still being staged makes the switch discard it. The page
behaviour, the field encodings and what has been exercised on hardware are in
[docs/plus-ui.md](docs/plus-ui.md).

### Configuration shell

`plus login` opens one session and keeps it open, stages edits in memory, and
posts them only on `commit`. That suits this firmware: it drops a write when a
second manager renders a page in between, and every flag command is a session
of its own.

```console
$ netgear-cli plus login 192.0.2.10
GS108Ev3  2.00.09  ·  8 ports · 802.1Q VLANs  ·  web
gs108ev3(config)# set vlan 10 tagged g8
gs108ev3(config)# set vlan 10 untagged g1-g3
gs108ev3(config)# set pvid g1 10
gs108ev3(config)# edit interface g3
gs108ev3(config-if-g3)# speed 100m-full
gs108ev3(config-if-g3)# top
gs108ev3(config)# compare
+ vlan 10          tagged g8, untagged g1-g3
  pvid g1          g1 1 -> 10
  interface g3     speed Auto -> 100M Full
3 changes
gs108ev3(config)# commit
Apply 3 changes? [y/N] y
  create vlan 10
  pvid g1
  interface g3
committed 3 changes
```

| Command | What it does |
| --- | --- |
| `set vlan <vid> tagged\|untagged\|removed <ports>` | stage membership; a new id is a new VLAN |
| `set vlan mode port-based\|8021q` | stage a mode change; warns before the table is erased |
| `set pvid <port> <vid>` | stage the untagged VLAN; the port joins that VLAN untagged too |
| `set interface <port> speed\|flow <value>` | stage a forced speed or flow control |
| `set mirror destination\|source ...` | stage mirroring |
| `edit vlan <vid>` / `edit interface <port>` / `edit mirror` | enter a subtree; bare verbs inside it |
| `delete vlan <vid>` / `delete pvid <port>` / `delete mirror` | stage a removal |
| `show [candidate\|running\|changes\|ports\|vlans\|pvids\|mirror\|info]` | read the candidate or the device |
| `compare` | the writes `commit` would post |
| `commit [yes]` | apply, then re-read the switch |
| `discard` | throw the candidate away |
| `export [file]` / `load <file>` | the candidate as `set` lines, and replay |
| `run <command>` | straight to the device: `info`, `stats`, `password`, `reboot` |
| `save` | explains why there is nothing to save |
| `clear` / `cls` | clear the screen |

A plan that touches VLAN 1 or changes the VLAN mode needs the whole word `yes`,
because this firmware has no rollback and VLAN 1 carries the switch's own
address. `commit` never runs from a script without that word.

Two rules come from the firmware rather than from taste:

- `set vlan` and `set pvid` on a port-based switch stage the move to 802.1Q,
  because this firmware has no VLANs otherwise. `compare` prints the mode line
  and the port-based groups the move erases, so nothing is lost silently.
- `set pvid` also stages the port as an untagged member of that VLAN. The
  firmware refuses a PVID otherwise (`Port 7 is not a member of VLAN 80!`).

`commit` applies the diff in dependency order and stops at the first failure,
then re-reads the switch so `compare` afterwards shows what is still staged
instead of replaying the writes that already landed.

`plus login` also refuses an address that answers another family: one
unauthenticated request to the root page names the interface, so a ProSAFE 5.4
switch gets a pointer to `netgear-cli info` instead of a login attempt against
the wrong path. The same check runs the other way: `info` against a Plus switch
used to fail with a bare `EOF` (the firmware closes the connection instead of
answering 404), and now says which command group to use. Detection lives in
`internal/detect`.

NSDP is a layer-2 protocol: it does not cross a router, so a switch reached
through NAT needs `--transport web`. The protocol is documented in
[docs/nsdp.md](docs/nsdp.md), including which parts have been verified against a
simulated switch and which have not yet been seen on hardware.

## REST proxy

`serve` exposes the same operations as JSON over HTTP, for callers that would
rather not reproduce the form dance:

```console
$ netgear-cli serve --listen 127.0.0.1:8080 --switch core=192.0.2.10 --token "$NETGEAR_PROXY_TOKEN"
$ curl -s -H "Authorization: Bearer $NETGEAR_PROXY_TOKEN" localhost:8080/v1/switches/core/ports
$ curl -s -X PUT -H "Authorization: Bearer $NETGEAR_PROXY_TOKEN" \
    -d '{"ports":["g1-g4"],"native":10}' localhost:8080/v1/switches/core/pvid
```

Endpoints, error codes and the auth model are in [docs/rest-api.md](docs/rest-api.md).

`netgear-cli models` prints the manifest's coverage:

```console
$ ./netgear-cli models --status supported
MODEL     STATUS     UI           PORTS  POE  SFP  CAPABILITIES
GS108Tv2  supported  prosafe-5.4  8      0    0    system.info,ports.show,pvid.show,pvid.set,vlan.show,vlan.membership,save
```

## Not yet covered

These are in the UI but not in the CLI, in rough order of how much work they
would be:

* Firmware and image management, including the dual-image switch.
* Configuration backup and restore. 5.4 has no HTTP download: the page pushes
  the file to a TFTP server you run, so the CLI would need a TFTP listener.
* SNMP configuration. Reads over SNMP v1/v2c/v3 are planned as a verification
  path; the agent's community, trap receivers and v3 users are not editable yet.
* QoS, ACLs, spanning tree, LAG/LACP, IGMP snooping and 802.1X. Each is a large
  page family of its own, and the LAG pages change port naming.
* Global settings such as flow control, green Ethernet, syslog, NTP, DNS,
  port mirroring and DoS protection.

## Layout

```
cmd/netgear-cli      command tree, serve
internal/api         REST layer over a driver interface
internal/discover    NSDP and SSDP probing, deduplication
internal/nsdp        NSDP encoder, decoder and unicast client (discovery + writes)
internal/conf        candidate configuration, diff and apply plan for the shell
internal/detect      which UI family an address serves, from its root page
internal/plus        Plus-family drivers: web UI and NSDP, behind one interface
internal/webui       session, login, page fetch, form submit
internal/prosafe     ProSAFE 5.4 pages: info, ports, PVID, VLAN membership
internal/manifest    model/profile schema, validation, cache
internal/htmlx       tolerant HTML reader for the switch pages
```

## Safety

Discovery is read-only and sends no credentials. Writes follow the UI's own
form semantics, keep every field the page rendered except the ones being
changed, and are read back before the command reports success. Nothing is
saved to NVRAM without an explicit `save --yes` or `{"confirm":true}`.

Writes that are destructive to a live link say so and need a flag: `poe cycle`
refuses a port that is delivering power without `--force`, `reboot` needs
`--yes`, and `vlan delete` refuses VLAN 1.

Passwords come from `--password`, `NETGEAR_PASSWORD`, or a prompt with echo
disabled. They are never written to disk, logged, or included in JSON.
