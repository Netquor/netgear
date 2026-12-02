# ProSAFE web UI families

Two different ProSAFE web UIs are easy to confuse, and they need different
drivers. The manifest records the difference as two profiles.

## 5.4.x: named form fields

GS108Tv2 and GS110TPv2, firmware 5.4.x. Verified against a GS108Tv2 running
5.4.2.30.

* Login is `POST /base/main_login.html` with `pwd`. The response is `200` with
  `Set-Cookie: SID=...`; it is never a redirect. A `Referer` header is
  required.
* Pages live under `/base/` and `/switching/`.
* Writes post the whole form plus `submt=16` (`0x10`). Without it the device
  accepts the request and changes nothing.
* Port selection is `selectedPorts=g1;g2;` with `multiple_ports=2`.
* VLAN membership uses `hiddenMem`, a comma-separated per-port state list
  (`1` tagged, `2` untagged, `3` blocked), with `hiddenTagged` and
  `hiddenUnTagged` carrying the matching port lists.
* The VLAN port page is `/switching/dot1q/vlan_port_cfg.html`; the PVID and
  admit mode page is `/switching/dot1q/qnp_port_cfg.html`.

The `prosafe-5.4` profile contains the page map.

### What a page's form actually contains

Every editable list page is drawn as one table with a blank template row on
top, then a read-only display row per object:

```
row 0   headers
row 1   id="editRow": inputs named pvid, ftype, priority, ...
row 2+  display rows: "g1 | 1 | 1 | Admit All | Disable | 0"
```

Nothing in a display row is a form control. The values the server acts on are
the template row's inputs plus the selection, so a change is a read-modify-write
of the page: fetch, keep every rendered default, override the template values,
and let the page's own JavaScript logic describe the selection.

The page's JavaScript confirms the exact contract
(`getCheckedPorts`, `submitform` in `/base/js/rollover.js`):

* `selectedPorts` is the checked display rows' names, joined with `;` and
  **trailing `;` included**: `g1;g2;`.
* `multiple_ports` is the number of checked rows on a PVID page. (Some pages
  set it to `1` for "more than one", which is why the code does not generalize
  from one page to another.)
* `submt` is `0x10`, written by `submitform` right before submit.
* Blank template values mean "leave that column alone". A batch that only sets
  `--native` sends `ftype=Blank`, not `ftype=all`.

`Driver.SetPVID` builds that payload field for field. The tests pin it.

### Two quirks that cost a session each

* `qnp_port_cfg.html` does not exist on 5.4.2.30: the device answers 404 and
  serves the table from `qnp_port_cfg_rw.html` instead. The reader tries the
  read page and falls back on the read/write page.
* The priority field has no blank state. Posting `priority=` returns `Error:
  Port Priority format is invalid.` **after applying the rest of the batch**,
  so the change lands while the CLI reports failure. The driver therefore never
  posts a blank priority: when `--priority` is not given it copies the first
  selected port's current value, which is what the page does when a row is
  checked. `--priority 0` is accepted and clears it.

### Verifying a write

A 200 response proves nothing on this firmware. After a write the driver reads
`/switching/dot1q/qnp_port_cfg.html` again and compares the *current* PVID,
admit mode, filtering and priority of every port in the batch against what was
requested. A silent no-op becomes `write not confirmed: g4 current PVID is 1,
want 10` instead of a success message.

### Reading without forms

Three page shapes need three readers:

* `sysInfo.html` is a two-column label/value table, plus a three-column
  versions block introduced by the header `Model Name | Boot Version |
  Software Version`.
* `port_cfg.html` is a real table with headers, but two header quirks: the
  "Maximum" header belongs to the "Frame Size" sub-header on the next row, and
  the last columns (frame size, MAC, LACP, LAG) have no header cell at all.
  The reader maps by header text and falls back to offsets after `Link Trap`.
* `vlan_cfg.html` has no readable cell text: each row is a disabled input named
  `<unit>.<slot>.<page>.vlanId`, `.vlanName`, `.vlanType`. The identity is in
  the field name suffix.

## Power over Ethernet

Two pages, and only on models with PoE ports:

* `/base/poe/poe_cfg.html` holds the chassis state as a label/value table:
  `Power Status` (`On`/`Off`), `Nominal Power` (the budget, e.g. `46 Watt`),
  `Threshold Power` (where the switch starts shedding ports), `Consumed Power`,
  and a `Traps` radio pair. The traps row nests a table inside a cell, so the
  row flattener splits it; read the checked `poeTraps` control from the form
  instead of the cell text.
* `/base/poe/poe_port_cfg.html` is a 14-column table: Port, Admin Mode, Max
  Power (W), Priority Level, Detection Mode, Class, Timer Schedule, Output
  Voltage (V), Output Current (mA), Output Power (W), Power Limit Type, Power
  Limit (mW), Status. Values carry no thousands separators and the unit lives
  in the header, not the cell. The limit is in milliwatts: `15400` is 15.4 W.

A model without PoE does not serve these pages cleanly. On a GS108Tv2 the
global page returns an empty body and the timer page hangs, so the driver never
probes these paths unless the manifest says the model has PoE ports.

Writes on the port page use the same envelope as PVID: `selectedPorts` with a
trailing `;`, `multiple_ports=1` only when more than one row is checked, one
`CBox_1` per row, `submt=0x10`, and the edit row's `poeAdminMode`,
`poePriority`, `poeDetectionMode`, `poePowerLimitType` and `poePowerLimit`. Its
template row is genuinely blank, so unrequested columns are harmless there.

`poe cycle` is two writes with a wait between them: admin Disable, sleep,
admin Enable, then read the table back. It refuses a port whose admin state is
not Enable (cycling cannot work) and refuses a port that is delivering power
unless forced, because the cycle reboots the attached device.



The membership page is `/switching/dot1q/vlan_port_cfg.html`, and every
interaction with it goes through `vlan_port_cfg_rw.html`:

* Its form action is the `_rw` page. A POST to the read page is `405 Method Not
  Allowed`, and a GET with `?vlanid=2` is accepted and ignored: the device keeps
  rendering VLAN 1. Selecting a VLAN is a POST with `vlanid` and the two derived
  lists cleared, which is what the dropdown's `screen_refresh()` does.
* The matrix is one hidden field. `hiddenMem` holds one digit per column, in
  grid order: `1` tagged, `2` untagged, `3` blocked (the third click state,
  drawn as `b.gif`, meaning "not a member of this VLAN"). The click cycle in
  `rollover.js` is `blocked -> tagged -> untagged -> blocked`, and it rewrites
  the field in place, two bytes per column, because the string is
  comma-separated single digits.
* `hiddenTagged` and `hiddenUnTagged` are derived names for display only: they
  list the columns in those two states as `0/1` (unit 0) and `3/1` (the LAG
  unit). A blocked port appears in neither list, so they cannot be used to read
  the matrix; the grid above them is the authority on order and naming.
* The grid is one expandable block per unit: a header row whose first cell says
  `PORT` or `LAG` and whose other cells are the numbers, then a row of
  `toggleImage(this, index, ...)` calls where `index` is the column position in
  `hiddenMem`. An 8-port switch reports 8 ports plus 4 LAGs, so 12 digits.
* Apply runs `resethidden()` and then sets `submt=0x10`, exactly like the PVID
  page. The driver clears both derived lists and posts `hiddenMem`.

Read-back is the only trustworthy confirmation here too: VLAN 2 and VLAN 3 on a
fresh GS108Tv2 come back as twelve `3`s, not as empty lists.

## Ports, identity and VLAN maintenance

All four use the same read-modify-write shape as PVID, including `submt=16`.

* `port_cfg.html` posts to `port_cfg_rw.html`, which is a real page: GET returns
  the table, POST applies with `selectedPorts`, one `CBox_1` per checked row,
  and the edit row's `adminMode`, `physicalMode`, `linkTrap`, `frameSize` and
  `portDesc`.
  **The template row is not blank.** It holds `adminMode=Enable`,
  `physicalMode=Auto`, `linkTrap=Enable` because checking a row copies those
  values into the edit row. Replaying the form as rendered therefore rewrites
  admin, speed and trap on every selected port. The driver posts only the
  columns the caller named and drops the rest before submit.
  Speeds are `Auto`, `MbpsHalfDuplex10`, `MbpsFullDuplex10`,
  `MbpsHalfDuplex100`, `MbpsFullDuplex100`, `MbpsFullDuplex1000`; the table
  renders them with spaces (`100 Mbps Full Duplex`).
* `sysInfo.html` posts to `sysInfo_rw.html`, which answers 404 on GET but
  accepts the POST. Fields are `sysName`, `sysLocation`, `sysContact`, each 31
  characters.
* `vlan_cfg.html` has no editable cells. *Add* posts the template row's
  `vlan_id` and `vlan_name` with `add=0x10`. *Delete* posts `delete=0x10` plus
  the row checkbox, whose name is `<unit>.<slot>.<page>.CBox_1`, found by
  matching the sibling `<unit>.<slot>.<page>.vlanId` value. VLAN 1 carries the
  management address and is refused by the driver. Neither action sends
  `submt`.
* `sys_reset.html` is a single checkbox `CBox_2` plus `submt=0x10`. The reply
  can be cut off mid-write; the driver treats a dropped connection after the
  post as sent and then polls `main_login.html` until the switch answers.

## Diagnostic pages

These render their tables on GET; the firmware runs the cable test while
drawing the page, so there is no apply step.

* `/switching/lldp/lldp_neighbors.html` — one row per remote entry: MSAP entry,
  local port, chassis ID subtype, chassis ID, port ID subtype, port ID, system
  name. The MSAP cell also carries hidden inputs whose values contain whole
  `<TR>` fragments; the reader's tokenizer already treats them as attribute
  values, so only the six visible cells are used.
* `/base/system/fwd_db.html` — VLAN ID, MAC Address, Interface, Status
  (`Learned`, `Management`).
* `/base/system/arp_cache.html` — two tables: MAC/IP/Interface, then
  Interface/IP/MAC/Type/Age.
* `/base/system/port/cableTest.html` — Port, Cable Status, Cable Length,
  Failure Location.
* `/base/system/stats/stats_port.html` — one interface at a time, selected by
  the `stats_intf` option value (the option text is the port name). Rows are
  label/value pairs, with the value sometimes in cell text and sometimes in an
  input's `VALUE`, including `Time Since Counters Last Cleared`.

## 6.3.x: grid forms

GS716Tv3, GS724Tv4, GS748Tv5, firmware 6.3.x. Login and pages were verified
against a GS716Tv3 running 6.3.1.19; the write path is not implemented yet.

* Login is `POST /base/cheetah_login.html` with `pwd`.
* Page paths are at the root, not under `/base/`:
  `/portsConfiguration.html`, `/vlanConfiguration.html`,
  `/portPvidConfiguration.html`, `/switching/dot1q/vlan_port_cfg.html`,
  `/portStatistics.html`, `/saveConfig.html`.
* Read pages are ordinary forms, but writes use a generic grid encoder:
  POST to `/<page>.html/a0` with hidden fields named `v_<row>_<column>`,
  checkboxes named `gecb<n>`, and `submit_flag` / `submit_target` for the
  action. Editing a row changes the `v_*` values and the checkbox marks the
  row.
* The same page names that work on 5.4 (`/base/system/port/port_cfg.html`,
  `/switching/dot1q/vlan_cfg.html`) return `404` here.

That is a second driver (`prosafe-grid`), not a second set of page paths. The
manifest keeps the models at `planned` until it exists, so the CLI never
offers a write the driver cannot perform.
