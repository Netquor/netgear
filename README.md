# netgear

Unofficial tooling for NETGEAR's small-business switches: a native Go management
CLI with a REST mode, a Python client and OpenAPI description for the GS108Tv2
ProSAFE UI, and the reverse-engineering notes behind both.

None of these switches has a documented API. Each one is driven through the
interface its own firmware serves, so the work is mostly a matter of recording
what the device does and then being careful about what the device does not say.

```
go/        native CLI: discovery, ProSAFE 5.4/6.3, Plus web UI, NSDP, REST server
python/    GS108Tv2 client, 163-page catalog, OpenAPI 3.1 spec
research/  Plus-family notes: utility unpacking, SOAP surface, capture tools
```

## What is covered

| Family | Firmware | Transport | State |
|---|---|---|---|
| ProSAFE 5.4 (GS108Tv2, GS110TPv2) | 5.4.2.x | HTML forms | reads and the main writes verified on hardware |
| ProSAFE 6.3 (GS110EMX and later grid UI) | 6.3.x | HTML + JSON | page map verified, writes pending |
| Plus (GS108Ev3, GS108PEv3, GS305E, GS308E, ...) | 2.00.x | HTML forms | reads, port speed, mirroring, password, reboot verified on hardware |
| Plus, same models | any | NSDP (UDP 63322) | complete driver, simulated switch only |

The Plus family is the interesting one: the same switches answer a binary UDP
protocol that NETGEAR's own ProSAFE Plus Utility uses, and it is both simpler and
more capable than the web UI. `--transport` picks between the two, and `auto`
tries NSDP first.

## Quick start, Go CLI

```console
$ go install github.com/Netquor/netgear/go/cmd/netgear-cli@latest
$ export PATH="$PATH:$(go env GOPATH)/bin"

$ netgear-cli discover                         # NSDP broadcast on the local segment
$ export NETGEAR_PASSWORD=...
$ netgear-cli plus ports --host 192.0.2.10
$ netgear-cli plus setport --host 192.0.2.10 --port g3 --speed 100m-full
$ netgear-cli plus login 192.0.2.10            # staged shell: set, compare, commit
$ netgear-cli serve --listen 127.0.0.1:8080 --switch core=192.0.2.10 --token "$TOKEN"
```

The shell is the friendly way in on the Plus models. It keeps one session open,
stages edits in memory, prints the writes `commit` would post, and applies only
those — which also avoids the firmware's habit of dropping a write when a
second manager renders a page in between:

```console
gs108ev3(config)# set vlan 10 tagged g8
gs108ev3(config)# set pvid g1 10
gs108ev3(config)# compare
gs108ev3(config)# commit
```

From a checkout, build it into place instead with
`cd go && go install ./cmd/netgear-cli`. Either way the binary lands in
`$(go env GOPATH)/bin` unless `GOBIN` says otherwise; re-running the command is
how you update it.

`go/README.md` has the full command list, the REST endpoints and the driver
layout. `go/docs/` documents each protocol: `prosafe-ui.md`, `plus-ui.md`,
`nsdp.md`, `discovery.md`, `rest-api.md`.

## Quick start, Python client

```bash
cd python
export GS108T_HOST=http://192.0.2.10
export GS108T_PASSWORD='...'
python3 gs108t.py login
python3 gs108t.py fields /base/system/port/port_cfg.html
python3 gs108t.py set /base/system/port/port_cfg.html --field 01=2 --dry-run
python3 selftest.py
```

Only the standard library is used: no `requests`, no PyYAML. `python/README.md`
covers the form contract, the crawl that produced `openapi.yaml`, and the pages
that are unsafe to request.

## Research

`research/plus-ui/` holds what the Plus driver was built from:

| File | Contents |
|---|---|
| `plus-utility-notes.md` | the vendor utility is an Adobe AIR app over a local SOAP server; no `.cgi` strings anywhere, and every action goes out as NSDP |
| `uapi-operations.txt` | the 93 SOAP operations in `UAPI.wsdl` |
| `crawl.py` | capture a Plus switch's pages and scripts, parameterised, no credentials written |
| `measure-settle.py` | reproduce the measurement behind the driver's write-verification delay |

The 5.4 research is the Python client itself: `catalog.json` is the page map
derived from the switch's own menu script, and `openapi.yaml` is the form
contract recovered by crawling it.

## Conventions

- One switch at a time, sequentially. None of these devices likes concurrent
  administrators, and one of them silently discards writes when it has one.
- Writes are read back before the command reports success, because several
  firmwares answer a dropped write with the same page they answer a good one.
- Nothing is committed to NVRAM without an explicit `save --yes`.
- Credentials come from a flag, an environment variable, or a prompt with echo
  disabled. They are never written to disk or logged.
- No host lists, no credential guessing, no parallel fan-out.

## Not affiliated

Not affiliated with or endorsed by NETGEAR. Model names are used only to say what
the code talks to. No vendor firmware is redistributed here.

## License

MIT. See [`LICENSE`](LICENSE).
