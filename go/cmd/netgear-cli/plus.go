// The plus command group manages the unmanaged-plus family: GS108Ev3,
// GS108PEv3, GS305E and the rest. Those models serve a small web UI and also
// answer NSDP, which is the protocol NETGEAR's own utility uses.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Netquor/netgear/go/internal/plus"
)

const plusNewPasswordEnv = "NETGEAR_NEW_PASSWORD"

func runPlus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		plusUsage(stdout)
		return 0
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "-h", "--help", "help":
		plusUsage(stdout)
		return 0
	case "login":
		return runPlusLogin(ctx, rest, stdout, stderr)
	}

	fs := newFlagSet("plus "+sub, plusSummary(sub), "netgear-cli plus "+sub+" [flags]")
	var (
		f        plusFlags
		selected stringList
		vid      = fs.Int("vid", 0, "VLAN id (setpvid)")
		newPass  = fs.String("new", "", "new password (password); default: $"+plusNewPasswordEnv)
		speed    = fs.String("speed", "", "auto, disable, 10m-half, 10m-full, 100m-half or 100m-full (setport)")
		flow     = fs.String("flow", "", "enable or disable (setport)")
		dest     = fs.String("dest", "", "mirroring destination port (setmirror)")
		sources  stringList
		off      = fs.Bool("off", false, "disable mirroring (setmirror)")
	)
	f.register(fs)
	switch sub {
	case "setpvid", "setport":
		fs.Var(&selected, "port", "port to act on, repeatable; also accepts g1,g2 and g1-g4")
	case "setmirror":
		fs.Var(&sources, "source", "port whose traffic is copied, repeatable; also accepts g1,g2 and g1-g4")
	case "info", "ports", "stats", "vlans", "pvids", "mirror", "password", "reboot":
	default:
		fmt.Fprintf(stderr, "netgear-cli plus: unknown subcommand %q\n\n", sub)
		plusUsage(stderr)
		return 2
	}
	if code, ok := parse(fs, rest); !ok {
		return code
	}

	b, err := f.backend(ctx)
	if err != nil {
		return fail(stderr, "plus "+sub, err)
	}
	defer b.Logout(context.Background())

	switch sub {
	case "info":
		info, err := b.Info(ctx)
		if err != nil {
			return fail(stderr, "plus info", err)
		}
		if f.json {
			return emitJSON(stdout, info)
		}
		pairs := [][2]string{
			{"model", info.Model},
			{"name", info.Name},
			{"serial", info.Serial},
			{"mac", info.MAC},
			{"firmware", info.Firmware},
			{"ip", info.IP},
			{"subnet_mask", info.Mask},
			{"gateway", info.Gateway},
			{"dhcp", info.DHCP},
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		for _, p := range pairs {
			if p[1] != "" {
				fmt.Fprintf(tw, "%s\t%s\n", p[0], p[1])
			}
		}
		tw.Flush()
		fmt.Fprintf(stdout, "transport\t%s\n", b.Kind())
		return 0

	case "ports":
		ports, err := b.Ports(ctx)
		if err != nil {
			return fail(stderr, "plus ports", err)
		}
		if f.json {
			return emitJSON(stdout, ports)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tSTATUS\tLINK SPEED")
		for _, p := range ports {
			fmt.Fprintf(tw, "%s\t%s\t%s\n", p.Name, p.Status, p.Linked)
		}
		if err := tw.Flush(); err != nil {
			return fail(stderr, "plus "+sub, err)
		}
		return 0

	case "stats":
		stats, err := b.Stats(ctx)
		if err != nil {
			return fail(stderr, "plus stats", err)
		}
		if f.json {
			return emitJSON(stdout, stats)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tRX BYTES\tTX BYTES\tCRC ERRORS")
		for _, s := range stats {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n", s.Port, s.RxBytes, s.TxBytes, s.CRCPackets)
		}
		if err := tw.Flush(); err != nil {
			return fail(stderr, "plus "+sub, err)
		}
		return 0

	case "vlans":
		vlans, err := b.VLANs(ctx)
		if err != nil {
			return fail(stderr, "plus vlans", err)
		}
		if f.json {
			return emitJSON(stdout, vlans)
		}
		if len(vlans) == 0 {
			// An empty table has two very different causes, and saying which
			// one it is saves a support question.
			mode, modeErr := b.VLANModeName(ctx)
			if modeErr != nil {
				mode = "unknown"
			}
			fmt.Fprintf(stdout, "no 802.1Q VLANs configured (VLAN mode: %s)\n", mode)
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "VLAN")
		for _, v := range vlans {
			fmt.Fprintf(tw, "%d\n", v.ID)
		}
		if err := tw.Flush(); err != nil {
			return fail(stderr, "plus "+sub, err)
		}
		return 0

	case "pvids":
		rows, err := b.PVIDs(ctx)
		if err != nil {
			return fail(stderr, "plus pvids", err)
		}
		if f.json {
			return emitJSON(stdout, rows)
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tPVID")
		for _, p := range rows {
			fmt.Fprintf(tw, "%s\t%d\n", p.Port, p.PVID)
		}
		if err := tw.Flush(); err != nil {
			return fail(stderr, "plus "+sub, err)
		}
		return 0

	case "mirror":
		m, err := b.MirrorConfig(ctx)
		if err != nil {
			return fail(stderr, "plus mirror", err)
		}
		if f.json {
			return emitJSON(stdout, m)
		}
		state := "disabled"
		if m.Enabled {
			state = "enabled"
		}
		fmt.Fprintf(stdout, "state\t%s\n", state)
		if m.Destination != "" {
			fmt.Fprintf(stdout, "destination\t%s\n", m.Destination)
		}
		if len(m.Sources) > 0 {
			fmt.Fprintf(stdout, "sources\t%s\n", strings.Join(m.Sources, ","))
		}
		return 0

	case "setpvid":
		if len(selected) == 0 || *vid == 0 {
			return fail(stderr, "plus setpvid", errors.New("setpvid needs --port and --vid"))
		}
		if err := b.SetPVID(ctx, selected, *vid); err != nil {
			return fail(stderr, "plus setpvid", err)
		}
		if f.json {
			return emitJSON(stdout, map[string]any{"ports": selected, "pvid": *vid})
		}
		fmt.Fprintf(stdout, "%s: PVID %d\n", strings.Join(selected, ","), *vid)
		return 0

	case "setport":
		if len(selected) == 0 {
			return fail(stderr, "plus setport", errors.New("setport needs --port"))
		}
		if *speed == "" && *flow == "" {
			return fail(stderr, "plus setport", errors.New("setport needs --speed, --flow or both"))
		}
		change := plus.PortChange{Speed: *speed, Flow: *flow}
		if err := b.SetPorts(ctx, selected, change); err != nil {
			return fail(stderr, "plus setport", err)
		}
		if f.json {
			return emitJSON(stdout, map[string]any{"ports": selected, "speed": *speed, "flow": *flow})
		}
		fmt.Fprintf(stdout, "%s: speed %s, flow %s\n", strings.Join(selected, ","), orUnchanged(*speed), orUnchanged(*flow))
		return 0

	case "setmirror":
		if !*off && (*dest == "" || len(sources) == 0) {
			return fail(stderr, "plus setmirror", errors.New("setmirror needs --dest and --source, or --off"))
		}
		m := plus.Mirror{Enabled: !*off}
		if m.Enabled {
			m.Destination = *dest
			m.Sources = sources
		}
		if err := b.SetMirror(ctx, m); err != nil {
			return fail(stderr, "plus setmirror", err)
		}
		if f.json {
			return emitJSON(stdout, m)
		}
		if m.Enabled {
			fmt.Fprintf(stdout, "mirroring enabled: %s <- %s\n", m.Destination, strings.Join(m.Sources, ","))
		} else {
			fmt.Fprintln(stdout, "mirroring disabled")
		}
		return 0

	case "password":
		np := *newPass
		if np == "" {
			np = os.Getenv(plusNewPasswordEnv)
		}
		if np == "" {
			return fail(stderr, "plus password", fmt.Errorf("pass --new or set $%s", plusNewPasswordEnv))
		}
		old, err := resolvePassword(f.password)
		if err != nil {
			return fail(stderr, "plus password", err)
		}
		if err := b.ChangePassword(ctx, old, np); err != nil {
			return fail(stderr, "plus password", err)
		}
		if f.json {
			return emitJSON(stdout, map[string]any{"changed": true})
		}
		fmt.Fprintln(stdout, "password changed")
		return 0

	case "reboot":
		if err := b.Reboot(ctx); err != nil {
			return fail(stderr, "plus reboot", err)
		}
		if f.json {
			return emitJSON(stdout, map[string]any{"rebooted": true})
		}
		fmt.Fprintln(stdout, "switch rebooted and answering again")
		return 0
	}
	return 2
}

func plusUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: netgear-cli plus <subcommand> --host ADDRESS [flags]
       netgear-cli plus login <host> [password <pw>] [flags]

Manage a Plus-family switch (GS108Ev3, GS108PEv3, GS305E, GS308E, ...) over
either its web interface or NSDP, the protocol NETGEAR's own utility uses.

Subcommands:
  login                open a configuration shell against one switch
  info                 identity, IP configuration and firmware
  ports                link state per port
  stats                traffic counters per port
  vlans                configured VLANs
  pvids                untagged VLAN per port
  mirror               port mirroring configuration
  setpvid              set the untagged VLAN of one or more ports
  setport              set speed or flow control on one or more ports
  setmirror            enable or disable port mirroring
  password             change the administrator password
  reboot               restart the switch and wait for it to answer

The shell stages edits in memory and posts them on commit, so one session
does the whole job and nothing is written until it has been reviewed:

  $ netgear-cli plus login 192.0.2.10
  gs108ev3(config)# set vlan 10 tagged g8
  gs108ev3(config)# set pvid g1 10
  gs108ev3(config)# compare
  gs108ev3(config)# commit

Flags shared by every subcommand:
  --host ADDRESS       switch address (required)
  --password PASSWORD  current password (default: $`+passwordEnv+`, else prompt)
  --transport MODE     auto, web or nsdp (default auto)
  --mac MAC            device MAC; only needed if the model ignores unicast NSDP
  --timeout DURATION   per-request timeout (default 15s)
  --json               print JSON
  --verbose            log requests to stderr
`)
}

func plusSummary(sub string) string {
	switch sub {
	case "login":
		return "Open a configuration shell against one switch."
	case "info":
		return "Show a Plus switch's identity and IP configuration."
	case "ports":
		return "Show link state and negotiated speed for every port."
	case "stats":
		return "Show per-port traffic counters."
	case "vlans":
		return "List configured VLAN ids."
	case "pvids":
		return "Show the untagged VLAN of every port."
	case "mirror":
		return "Show the port mirroring configuration."
	case "setpvid":
		return "Set the untagged VLAN of one or more ports."
	case "setport":
		return "Set speed or flow control on one or more ports."
	case "setmirror":
		return "Enable or disable port mirroring."
	case "password":
		return "Change the administrator password."
	case "reboot":
		return "Restart the switch."
	}
	return "Manage a Plus-family switch."
}

type plusFlags struct {
	host      string
	password  string
	mac       string
	transport string
	timeout   time.Duration
	json      bool
	verbose   bool
	noVerify  bool
}

func (p *plusFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&p.host, "host", "", "switch address (required)")
	fs.StringVar(&p.password, "password", "", "current password (default: $"+passwordEnv+", else prompt)")
	fs.StringVar(&p.transport, "transport", "auto", "auto, web or nsdp")
	fs.StringVar(&p.mac, "mac", "", "device MAC; only needed if the model ignores unicast NSDP")
	fs.DurationVar(&p.timeout, "timeout", 15*time.Second, "per-request timeout")
	fs.BoolVar(&p.json, "json", false, "print JSON instead of a table")
	fs.BoolVar(&p.verbose, "verbose", false, "log requests to stderr")
	fs.BoolVar(&p.noVerify, "no-verify", false, "skip the read-back check after a write")
}

func (p *plusFlags) backend(ctx context.Context) (plus.Backend, error) {
	if p.host == "" {
		return nil, errors.New("no switch address: pass --host (for example --host 192.0.2.10)")
	}
	o := plus.Options{Host: p.host, MAC: p.mac, Timeout: p.timeout, NoVerify: p.noVerify}
	if p.verbose {
		o.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, format+"\n", args...)
		}
	}
	// NSDP reads need no credentials at all, so an explicit NSDP run does not
	// stop to prompt for one. Writes and the web transport do.
	if p.transport == "nsdp" {
		o.Password = p.password
		if o.Password == "" {
			o.Password = os.Getenv(passwordEnv)
		}
		return plus.Open(ctx, "nsdp", o)
	}
	pw, err := resolvePassword(p.password)
	if err != nil {
		return nil, err
	}
	o.Password = pw
	return plus.Open(ctx, p.transport, o)
}

// orUnchanged keeps the summary line readable when only one of the two
// settings was named.
func orUnchanged(v string) string {
	if v == "" {
		return "unchanged"
	}
	return v
}

func emitJSON(w io.Writer, v any) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(w, "netgear-cli: %v\n", err)
		return 1
	}
	fmt.Fprintln(w, string(b))
	return 0
}
