# REST interface

`netgear-cli serve` puts a JSON interface in front of one or more switches.
Everything it does goes through the same driver the CLI uses, so a write still
carries `submt=0x10`, keeps every field the page rendered, and is read back
before the request succeeds.

```console
$ export NETGEAR_PASSWORD=...
$ netgear-cli serve --listen 127.0.0.1:8080 \
    --switch core=192.0.2.10 --switch lab=192.0.2.11 \
    --token "$NETGEAR_PROXY_TOKEN"
```

A switch can also be given without a name, in which case the id is `default`:

```console
$ netgear-cli serve --host 192.0.2.10
$ curl -s localhost:8080/v1/switches/default/ports
```

## Endpoints

| Method | Path | Body | Result |
| --- | --- | --- | --- |
| GET | `/v1/switches` | | ids and addresses; no login |
| GET | `/v1/switches/{id}` | | address plus `info` |
| GET | `/v1/switches/{id}/info` | | model, firmware, serial, uptime |
| GET | `/v1/switches/{id}/ports` | | port state |
| PUT | `/v1/switches/{id}/ports` | `{"ports":["g1-g2"],"admin":"disable","description":"uplink"}` | applied + verified |
| GET | `/v1/switches/{id}/poe` | | PoE budget, consumed power, per-port PSE state |
| GET | `/v1/switches/{id}/neighbors` | | LLDP remote entries |
| GET | `/v1/switches/{id}/macs` | | forwarding database |
| GET | `/v1/switches/{id}/arp` | | ARP cache |
| GET | `/v1/switches/{id}/cabletest` | | cable status, length, fault location |
| GET | `/v1/switches/{id}/stats?port=g1` | | detailed counters for one interface |
| PUT | `/v1/switches/{id}/poe` | `{"ports":["g1"],"admin":"disable"}` | applied + verified |
| POST | `/v1/switches/{id}/poe/cycle` | `{"ports":["g1"],"wait_seconds":5,"force":false}` | power off, wait, power on |
| PUT | `/v1/switches/{id}/poe/traps` | `{"state":"enable"}` | applied + verified |
| GET | `/v1/switches/{id}/pvid?port=g1,g2` | | PVID, admit mode, filtering, priority |
| PUT | `/v1/switches/{id}/pvid` | `{"ports":["g1-g4"],"native":10,"admit":"vlan"}` | applied + verified |
| GET | `/v1/switches/{id}/vlans` | | VLAN ids, names, types |
| POST | `/v1/switches/{id}/vlans` | `{"vlan":10,"name":"office"}` | applied + verified |
| DELETE | `/v1/switches/{id}/vlans/{vlan}` | | applied + verified |
| GET | `/v1/switches/{id}/vlans/{vlan}/members?port=g1` | | per-port membership |
| PUT | `/v1/switches/{id}/vlans/{vlan}/members` | `{"ports":["g1"],"state":"tagged"}` | applied + verified |
| PUT | `/v1/switches/{id}/info` | `{"name":"core-switch","location":"rack 4"}` | applied + verified |
| POST | `/v1/switches/{id}/reboot` | `{"wait":true,"wait_seconds":120}` | `sent`, and `ready` when it answered again |
| POST | `/v1/switches/{id}/save` | `{"confirm":true}` | NVRAM written |

Port lists accept what the CLI accepts: `g1`, `g1,g2`, `g1-g4`, `lag1`.

`PUT /ports` only sends the columns named in the body: a description change
does not touch admin state, speed or link trap, because the page's template row
would otherwise replay its own defaults. `description` must be present to be
changed; `""` clears it.

PoE writes accept `admin`, `priority`, `detection`, `limit_type` and `limit_mw`.
`POST /poe/cycle` refuses a port that is administratively disabled, and refuses
a port that is delivering power unless `"force":true`, because the cycle
reboots whatever is plugged into it.

`DELETE /vlans/1` is rejected: VLAN 1 carries the management address.

`POST /reboot` returns as soon as the switch has been asked to restart when
`"wait":false`. With the default wait it polls the login page until the device
answers and then reports `"ready":true`; a switch that never comes back is a
504 when the request deadline expires.

Membership states are `tagged`, `untagged` and `blocked`. `blocked` is the
firmware's third click state: the port is excluded from that VLAN. Blocking the
port the request arrives through ends the session, so a remote caller should
change a different port first.

## Errors

| Status | Meaning |
| --- | --- |
| 400 | malformed request, unknown JSON field, unknown port or VLAN, nothing to change |
| 401 | missing or wrong bearer token |
| 404 | unknown switch id |
| 502 | the switch refused, timed out, or did not confirm the write |
| 504 | the request hit its deadline |

The body is always `{"error": "..."}`. A write that the switch accepted and then
did not perform is a 502 whose message names the port and the value that did not
take, for example:

```json
{"error":"prosafe: write not confirmed: g4 current PVID is 1, want 10"}
```

## Session and concurrency

The firmware keeps one session per browser and answers concurrent form posts
with whatever state it happens to have, so requests are serialized per switch.
The login is lazy and cached; a 401 or 403 from the switch drops the cached
session and retries the operation once.

## Auth

The server holds switch passwords, so it listens on loopback by default and
requires a bearer token when `--token` or `NETGEAR_PROXY_TOKEN` is set:

```console
$ curl -s -H "Authorization: Bearer $NETGEAR_PROXY_TOKEN" \
    localhost:8080/v1/switches/core/ports
```

`?token=` is accepted as well, because curl examples are easier that way; it
ends up in shell history and server logs, so the header is the better habit.
With no token the server warns on startup and answers anything that can reach
its address.

`--json` and `--verbose` behave as elsewhere: `--verbose` logs one line per
request (`GET /v1/switches/core/ports -> 200`) and each switch error.
