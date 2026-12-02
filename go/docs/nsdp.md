# NSDP transport for the Plus family

The Plus-family switches serve two control planes: the small web UI (`*.cgi`,
one session at a time, a per-page `hash`) and NSDP, a binary UDP protocol. NSDP
is what NETGEAR's own ProSAFE Plus Utility uses; there is not a single `.cgi`
string in that utility's binaries. It has no session, no cookie and no HTML,
which makes it a better fit for a CLI.

`netgear-cli plus` uses NSDP when it can and the web UI otherwise:

```console
$ ./netgear-cli plus info  --host 192.0.2.10          # auto: NSDP, then web
$ ./netgear-cli plus ports --host 192.0.2.10 --transport nsdp
$ ./netgear-cli plus info  --host 192.0.2.10 --transport web
```

## Packet layout

All integers are big-endian.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version, always 1 |
| 1 | 1 | operation: 1 read request, 2 read reply, 3 write request, 4 write reply |
| 2 | 2 | result code |
| 4 | 2 | type of the rejected TLV, when the result names one |
| 8 | 6 | manager MAC |
| 14 | 6 | device MAC, all zero addresses every device |
| 22 | 2 | sequence number |
| 24 | 4 | signature `NSDP` |
| 32 | … | TLVs: type uint16, length uint16, value |
| end | 4 | end marker `0xffff0000` |

A read request carries the wanted types with a zero length. A write request
carries the password TLV first, then the values.

## Types the driver uses

| Type | Meaning | Direction |
| --- | --- | --- |
| `0x0001` | model | read |
| `0x0003` | name | read |
| `0x0004` | MAC | read |
| `0x0005` | location | read |
| `0x0006` / `0x0007` / `0x0008` | IP / netmask / gateway | read |
| `0x0009` | new password | write |
| `0x000a` | current password, authenticates the request | write |
| `0x000b` | DHCP mode (0 static, 1 DHCP, 2 renew) | read |
| `0x000d` / `0x000e` / `0x000f` | firmware slot 1 / slot 2 / next boot slot | read |
| `0x0013` | reboot | write |
| `0x0400` | factory reset | write, not implemented |
| `0x0c00` | link status: one TLV per port, `[port, code]` | read |
| `0x1000` | counters: one TLV per port, `[port, 6 × uint64]` | read |
| `0x1400` | clear counters | write |
| `0x2000` | VLAN mode (0 none, 1 port, 2 id, 3 802.1Q, 4 extended) | read |
| `0x2400` | port-based VLAN table | read |
| `0x2800` | 802.1Q VLAN table | read, write |
| `0x2c00` | delete a VLAN | write |
| `0x3000` | PVID: one TLV per port, `[port, uint16 vlan]` | read, write |
| `0x3400` / `0x3800` | QoS mode / per-port priority | read |
| `0x4c00` / `0x5000` / `0x5800` | ingress / egress / broadcast rate limit | read |
| `0x5c00` | port mirroring | read, write |
| `0x6000` | number of ports | read |
| `0x6800` / `0x6c00` / `0x7000` | IGMP snooping, unknown-multicast block, header validation | read |
| `0x7800` | serial number | read |

Port bitmasks are big-endian: port 1 is the high bit of the first byte, so eight
ports fit in one byte (`g1,g8` = `0x81`) and sixteen in two.

### Table encodings

* Link status code: 0 down, 1 10M half, 2 10M full, 3 100M half, 4 100M full,
  5 1G. These are the codes the protocol reference documents; a model that
  reports something else shows the raw code.
* Counters: `port` then `rx bytes`, `tx bytes`, `packets`, `broadcast`,
  `multicast`, `CRC errors`, each a 64-bit big-endian integer.
* 802.1Q VLAN: `uint16 vlan id`, tagged mask, untagged mask. The masks are
  `ceil(ports/8)` bytes each. Writing an existing id replaces its membership.
* PVID: `port`, `uint16 vlan id`.
* Mirroring: `destination` (0 disables), one reserved byte, source mask.

## Authentication

Writes carry type `0x000a` with the password XORed with the fixed string
`NtgrSmartSwitchRock`, repeated when the password is longer. Type `0x0009`
carries the new password the same way. This is obfuscation, not encryption: the
key is public and the same in every build.

The 2016 GS105Ev2 disclosure showed that some firmware accepts type `0x9400`
with an empty value as "no authentication performed", which changes the
password without knowing it. This driver never sends `0x9400`, even though it
would make password recovery easier.

After a successful write the switch answers with opcode 4 and result 0. A
rejected write carries one of the codes from the utility's `ErrorCodeDesc.xml`
(3 unknown TLV type, 4 length error, 5 value error, 7 incorrect password, ...).

## What is implemented

| Operation | NSDP | Web |
| --- | --- | --- |
| identity, IP configuration | yes | yes |
| link state and speed | yes | yes |
| configured speed and flow control | no | yes |
| traffic counters | yes | yes |
| VLAN list | yes | yes |
| VLAN add / delete | driver only | driver only |
| PVID read / write | yes | yes |
| mirroring read / write | yes | yes |
| password change | yes | yes |
| reboot | yes | yes |

"driver only" means the code is there and covered by tests but has no
subcommand yet: the test units available are in port-based VLAN mode, or
reachable only through a router, so the write path could not be exercised where
a mistake would cost the operator their uplink.
| cable test | no (reply not decoded) | yes |
| PoE | no | no page on the tested model |

Port speed and flow control are the one write that exists only over the web UI:
the port-status TLV reports the negotiated speed, and nothing in the utility's
operation list or the published dissectors shows a write that forces it, so
`--transport nsdp` refuses that command and names the alternative.

The web transport has a quirk that makes verification easy to get wrong: a page
render that arrives while a write is still being staged discards the write. See
[docs/plus-ui.md](plus-ui.md).

## Caveats

* **NSDP does not cross a router.** It is a layer-2 protocol: the switch answers
  a unicast datagram only from the same broadcast domain. Running the CLI from a
  machine that reaches the switch through NAT or a routed link will fail with
  `no response from device`, even when the web UI works. Use the web transport
  there.
* **The link-speed code table is from the protocol reference, not from a live
  Plus device.** The client itself is exercised end to end against a simulated
  switch in `internal/nsdp/client_test.go`, including writes, password
  authentication and read-back verification, but no real switch has been
  reached over NSDP from the machine this was written on. Treat NSDP output as
  experimental until it has been run on the segment.
* Enabling 802.1Q over NSDP erases the current VLAN configuration, exactly as it
  does in the web UI. The driver does not expose that write.
* Factory reset is not implemented: it wipes the configuration and there is no
  undo.

## Sources

* NSDP message layout and the original TLV table: the protocol's public
  description and the `nsdp` dissector field list.
* TLV numbers above `0x0013` and the table encodings: the FreeBSD-licensed
  `ProSafeLinux` client, cross-checked against the operation list in the
  ProSAFE Plus Utility's `UAPI.wsdl`.
* Password obfuscation and the `0x9400` bypass: the 2016 GS105Ev2 disclosure.
* Result texts: `ErrorCodeDesc.xml` from the ProSAFE Plus Utility.
