# Device discovery

`netgear-cli discover` finds NETGEAR devices without credentials or a known
address. It implements the same two probes NETGEAR's own discovery tool uses:
NSDP for switches, and optionally SSDP for access points and ReadyNAS boxes.

## Where the protocol came from

`NETGEAR_Discovery_Tool_Windows-V2.0.7.zip` is a Nullsoft installer wrapping a
64-bit Electron application (`resources/app.asar`, 33 MB). The asar archive is
uncompressed enough to read directly, and the discovery logic is plain
JavaScript in four files:

| File | Contents |
| --- | --- |
| `assets/js/nsdp.js` | NSDP packet layout, request tags, response parser |
| `assets/js/upnp.js` | SSDP M-SEARCH, device description fetch, NETGEAR filtering |
| `assets/js/searching.js` | probe scheduling, duplicate removal, model image mapping |
| `assets/js/networkselection.js` | interface enumeration and selection |

The release notes for 2.0.7 name the only protocol change: "Support for
displaying the device serial number". That is the private TLV `0x7800`, which
is requested only by the tool's second request variant.

Nothing from the application is copied into this repository. The Go code is an
independent implementation of the wire format described below.

## NSDP

NSDP is a UDP protocol. A request is broadcast to port 63322 and every switch
on the segment answers with a TLV list. The tool also probes a second channel,
source port 63323 to destination 63324, because some firmware only answers
there.

### Packet

All integers are big-endian. The header is 32 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version, always 1 |
| 1 | 1 | operation: 1 read request, 2 read response, 3/4 write |
| 2 | 2 | result |
| 4 | 4 | reserved / failure TLV |
| 8 | 6 | host MAC (sender) |
| 14 | 6 | device MAC; all zeroes addresses every device |
| 20 | 2 | reserved |
| 22 | 2 | sequence |
| 24 | 4 | signature `NSDP` (`4e 53 44 50`) |
| 28 | 4 | reserved |

The body is a list of TLVs, each `type` (2), `length` (2), `value` (length).
A read request sends each wanted type with a zero length. The end marker is
`ff ff 00 00` (`0xffff0000`).

### Types used by discovery

| Type | Meaning | Encoding |
| --- | --- | --- |
| `0x0001` | model | string |
| `0x0002` | hostname (older firmware) | string |
| `0x0003` | device name | string |
| `0x0004` | MAC address | 6 bytes |
| `0x0005` | location | string |
| `0x0006` | IP address | 4 bytes |
| `0x0007` | netmask | 4 bytes |
| `0x0008` | gateway | 4 bytes |
| `0x000b` | DHCP mode | 1 = DHCP, 2 = static |
| `0x000c` | unknown, requested by the tool | likely port count |
| `0x000d` | firmware slot 1 | string |
| `0x000e` | firmware slot 2 | string |
| `0x000f` | active image | 1 or 2 |
| `0x0014` | unknown, requested by the tool | ignored |
| `0x7800` | serial number | string |
| `0x7400` | unknown, requested by the tool | ignored |
| `0x0c00` | port status | table, not used yet |
| `0x1000` | port counters | table, not used yet |
| `0x2800` | VLAN information | table, not used yet |
| `0x2c00` | delete VLAN | write, not used yet |

### Requests the tool sends

* First variant: types `0001 0002 0003 0004 0005 0006 0007 0008 000b 000c
  000d 000e 000f`, then the end marker.
* Second variant: types `0001 0003 0004 0006 0007 0008 000b 000c 000d 000e
  000f 0014 7800 7400`, then the end marker.

`netgear-cli` sends one combined request with the union of both lists, on both
channel pairs. That is what `internal/nsdp.ReadRequest` builds, and
`TestVendorPacketLayout` pins the second variant byte for byte.

### Response handling

The tool slices off the 32-byte header and walks the TLVs, advancing only when
it sees the next expected type. That is fragile: a firmware that answers in a
different order loses the rest of the message. `internal/nsdp.Parse` instead
collects every TLV and looks values up by type, tolerates unknown types, and
accepts a missing end marker (some builds truncate it).

The firmware string comes from the slot selected by `0x000f`: slot 2 when it
reports `2`, slot 1 otherwise. If neither slot has a value the tool displays
`Check Web GUI`; here the field is simply left empty.

### Timing

The tool starts a server socket per interface, sends the two variants, then
retransmits the first variant twice at five-second intervals, for a ten-second
window. `netgear-cli discover` retransmits at 1 s, 3 s and 5 s and defaults to
an 8 s window; `--timeout` changes it.

## SSDP

`--ssdp` adds the UPnP probe. It sends `M-SEARCH` to `239.255.255.250:1900`
for three device types:

* `urn:schemas-upnp-org:device:InternetGatewayDevice:1`
* `urn:schemas-upnp-org:device:WLANAccessPointDevice:1`
* `urn:schemas-upnp-org:device:networkstoragedevice:1`

Each `LOCATION` response is fetched and parsed as a UPnP device description.
A device is kept when `manufacturer` starts with `NETGEAR` and the model starts
with one of `FS GS JGS MS S8 XS GC M430 M435 M425 BR PR WAC WAX WBE ReadyNAS`.

The tool resolves each address to a MAC through the host ARP cache. Ours does
not: the MAC is empty for SSDP-only results, which is enough to open the web UI
by address. Switches answer NSDP with their MAC, so this only affects access
points and NAS boxes.

## Using it

```console
$ netgear-cli discover
MODEL      NAME         IP             MAC                FIRMWARE   SERIAL     IFACE
GS108Tv2   lab-switch   192.0.2.10     8c:3b:ad:00:00:01  5.4.2.30   SN000001   en0

$ netgear-cli discover --json
{
  "command": "discover",
  "count": 1,
  "devices": [
    {
      "protocol": "nsdp",
      "model": "GS108Tv2",
      "name": "lab-switch",
      "ip": "192.0.2.10",
      "mac": "8c:3b:ad:00:00:01",
      "serial": "SN000001",
      "firmware": "5.4.2.30",
      "dhcp": "dhcp",
      "netmask": "255.255.255.0",
      "gateway": "192.0.2.1",
      "interface": "en0",
      "response_ip": "192.0.2.10"
    }
  ]
}
```

Flags:

| Flag | Meaning |
| --- | --- |
| `--interface NAME` | probe only this interface; repeatable |
| `--unicast ADDR` | also probe this address directly; repeatable |
| `--timeout DURATION` | listen window, default `8s` |
| `--json` | machine-readable output |
| `--ssdp` | also look for access points and ReadyNAS |
| `--verbose` | log probe progress to stderr |

## Limits

* NSDP is link-local. Broadcasts do not cross routers, VLAN boundaries or a
  VPN. On a routed segment use `--unicast`, and expect the switch or a firewall
  to drop unsolicited UDP if it is not on the same broadcast domain.
* Discovery needs UDP 63321/63323 locally and 63322/63324 on the switch. If
  another discovery tool holds the source port, the probe falls back to an
  ephemeral port; switches answer the sender, so this still works.
* Some models are Plus/Essentials switches with no SNMP and a different web UI,
  but they still answer NSDP; that is why discovery is the right first step
  before model detection over HTTP.
* A device that reports no MAC, model or serial is ignored. That filters
  stray UDP replies from non-NSDP services.
