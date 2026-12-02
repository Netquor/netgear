# ProSAFE Plus Utility 2.7.7 — unpacking notes

Extracted by running the InstallShield self-extractor under Wine. The overlay of
the original `.exe` is encrypted and starts with an `NB10` debug record, so
signature scanning and `unshield`/`cabextract` cannot open it; running the
vendor stub is the only practical way in.

## What is inside

It is an **Adobe AIR** application, not .NET:

| Path | Role |
|---|---|
| `NetGear.swf` | the whole UI and workflow logic (1081 ActionScript classes) |
| `ProSAFE Plus Utility.exe` | AIR launcher stub |
| `NsdpManager.exe` | SOAP server on `127.0.0.1:10101` (RRCP) and `:10102` (SCCD); speaks NSDP to the switches |
| `NetGearServer.exe` | companion server process |
| `NsdpClient.exe` | discovery helper |
| `UAPI.wsdl` | SOAP contract the AIR UI uses against the local agent |
| `mycomponents/Config/*.ini` | 164 messages, incl. the error catalogue |
| `mycomponents/ErrorCode/ErrorCodeDesc.xml` | NSDP return codes |
| `uplus_config.ini` | vendor id, chip ids, supported-module lists |

## The important discovery

The utility **never touches the web UI**. There is not one `.cgi` string in any
binary. Everything is done over **NSDP (UDP)** through `NsdpManager.exe`, whose
exported surface is `nsdp_command_create` / `nsdp_command_send` /
`nsdp_set_tlv_type` / `nsdp_set_tlv_value` / `nsdp_manager_login_switch`.

So the Plus family has two control planes:

1. the web UI (`*.cgi`, one session, per-page `hash`), already implemented in
   `internal/plus`;
2. NSDP over UDP, which is what NETGEAR's own tool uses: no session limit, no
   hash, no HTML parsing.

The second one is the more robust path and is worth implementing.

## Size of the surface (from `UAPI.wsdl`)

93 distinct operations, for example:

`AddSwitchToDB`, `AddVIDToVLAN`, `BootloaderUpgrade`, `ChangePassword`, `ChangeVLANType`, `ClearAllPortCounters`, `CloseServer`, `DelOnePortFromVLAN`, `DelOneVLAN`, `FirmwareUpgrade`, `GetAll8021QVLANID`, `GetAllLAG`, `GetAllPortAdminStatus`, `GetAllPortBroadcastStormRate`, `GetAllPortPVID`, `GetAllPortPriority`, `GetAllPortRate`, `GetAllPortStatistics`, `GetAllPortStatus`, `GetAllPortTagStatus`, `GetAllTagBasedVLAN`, `GetAllUplinkPort`, `GetAllVLAN`, `GetAllVLANID`, `GetBasic8021QVLAN`, `GetBasicPortBasedVLAN`, `GetBootloaderVersion`, `GetBroadcastFilterStatus`, `GetEEPROMValue`, `GetIgsStaticRouterPort`, `GetLAGGroupNum`, `GetManagementLoopDetection`, `GetManagementLoopPrevention`, `GetManagementPowerSaving`, `GetManagementPowerSavingFlag`, `GetMax1QVLANGroupSupported`, `GetMulticastIgmpSnooping`, `GetOneLAG`, `GetOnePortPVID`, `GetOnePortStatus`
...

Full list is in `uapi-operations.txt` next to this file.

## Model lists

`uplus_config.ini` gates support by product name:

```
[SupportModule]  GS105E, GS105E*, GS108Ev1, GS108Ev1*, GS108PEv1, GS108PEv1*
[SpecialModule]  GSS108E, GSS116E, GS105Ev2, GS105PE, GSS108EPP, GS408EPP,
                 GS808E, GS750E, GS110EMX, XS724EM, XS512EM, GS305E
[OneToOneModule] GSS108E, GSS108EPP, GS408EPP, GS808E
```

`NetGear.swf` carries 27 product strings:

FS116E, GS105E, GS105EVersion, GS105Ev2, GS105PE, GS108Ev3, GS108PEv3, GS110EMX, GS116Ev2, GS305E, GS308E, GS408EPP, GS750E, GS808E, GS810EMXI, GS908E, GSS108E, GSS108EPP, GSS116E, JFS524E, JGS516PE, JGS524Ev2, JGS524PE, XS512EM, XS708Ev2, XS716E, XS724EM

Product names are read from the switch at run time (`GetUapi_UplusSwitchInfo`),
so there is no static model→port-count table to lift; port count comes from
`GetPortNumber`.

## Error codes worth knowing

The web UI and the utility both use "3 strikes" lockout:

```
Error14 = The switch is locked due to 3 unsuccessful log in attempts.
          Wait 30 minutes and then try again.
```

That explains every "maximum number of attempts" seen during testing: it is a
30-minute timer, not a permanent state.

```
Error10 = Use the web browser-based management interface to manage this device.
Error15 = The Plus Utility management is currently disabled for this switch.
```

`Error15` is the other side of the web UI's `plus_utility.cgi`
(`status=Enable|Disable`): turning the utility off in the web UI makes NSDP
management refuse with exactly this message.

## Feature surface the CLI does not cover yet

From the operation list: LAG, IGMP snooping v3, loop detection and prevention,
power saving, port LED control, broadcast storm rate, ingress/egress rate limit,
QoS mode, EEPROM read/write, firmware and bootloader upgrade, config save and
restore, factory default.

## Artefacts

- decompiled ActionScript: `/tmp/plus-src` (regenerate with
  `java -jar ffdec.jar -export script <out> NetGear.swf`)
- this note lives outside the published repo; only protocol facts belong in
  `netgear-cli/docs`.
