// Command netgear-cli manages NETGEAR switches.
//
// The command tree is small on purpose. `discover` finds devices without a
// known address, `models` prints what the manifest knows, and the per-device
// commands speak to one switch's web interface. Every command prints a table
// by default and JSON with --json.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Netquor/netgear/go/internal/detect"
	"github.com/Netquor/netgear/go/internal/discover"
	"github.com/Netquor/netgear/go/internal/manifest"
	"github.com/Netquor/netgear/go/internal/prosafe"
	"github.com/Netquor/netgear/go/internal/webui"
)

const version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, args []string, stdout, stderr io.Writer) int
}

var commands []command

func init() {
	commands = []command{
		{"discover", "find NETGEAR devices on the local network", runDiscover},
		{"info", "show a switch's identity and firmware", runInfo},
		{"ports", "list port state", runPorts},
		{"neighbors", "list LLDP neighbors", runNeighbors},
		{"macs", "list the forwarding database", runMACs},
		{"arp", "list the ARP cache", runARP},
		{"cabletest", "run the cable diagnostic", runCableTest},
		{"stats", "show detailed counters", runStats},
		{"poe", "show power-over-ethernet state", runPoE},
		{"vlan", "list VLANs, or read and change port membership", runVLAN},
		{"pvid", "show or change a port's native VLAN and admit mode", runPVID},
		{"plus", "manage a Plus-family switch over its web UI or NSDP", runPlus},
		{"save", "write the running configuration to NVRAM", runSave},
		{"reboot", "restart the switch", runReboot},
		{"serve", "serve a JSON REST interface over HTTP", runServe},
		{"models", "list the models the manifest covers", runModels},
		{"version", "print the version", runVersion},
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return 0
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	}
	for _, c := range commands {
		if c.name == args[0] {
			return c.run(ctx, args[1:], stdout, stderr)
		}
	}
	fmt.Fprintf(stderr, "netgear-cli: unknown command %q\n\n", args[0])
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "netgear-cli %s\n\nUsage:\n  netgear-cli <command> [flags]\n\nCommands:\n", version)
	for _, c := range commands {
		fmt.Fprintf(w, "  %-10s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(w, "\nRun `netgear-cli <command> --help` for flags.\n"+
		"Passwords come from --password or %s; they are never written to disk.\n", passwordEnv)
}

func runVersion(_ context.Context, _ []string, stdout, _ io.Writer) int {
	fmt.Fprintln(stdout, version)
	return 0
}

// --- shared connection flags ---------------------------------------------

type connFlags struct {
	host     string
	password string
	user     string
	insecure bool
	timeout  time.Duration
	json     bool
	verbose  bool
	noVerify bool
}

func (c *connFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.host, "host", "", "switch address, with optional port and scheme (required)")
	fs.StringVar(&c.password, "password", "", "login password (default: $"+passwordEnv+", else prompt)")
	fs.StringVar(&c.user, "user", "", "login name, for firmware that has one")
	fs.BoolVar(&c.insecure, "insecure", false, "skip TLS verification (the switch's certificate is self-signed)")
	fs.DurationVar(&c.timeout, "timeout", 15*time.Second, "per-request timeout")
	fs.BoolVar(&c.json, "json", false, "print JSON instead of a table")
	fs.BoolVar(&c.verbose, "verbose", false, "log requests to stderr")
	fs.BoolVar(&c.noVerify, "no-verify", false, "skip the read-back check after a write")
}

func (c *connFlags) driver(ctx context.Context) (*prosafe.Driver, error) {
	if c.host == "" {
		return nil, errors.New("no switch address: pass --host (for example --host 192.0.2.10)")
	}
	pw, err := resolvePassword(c.password)
	if err != nil {
		return nil, err
	}
	sess, err := webui.New(webui.Options{
		Host:          c.host,
		Password:      pw,
		User:          c.user,
		LoginPath:     "/base/main_login.html",
		PasswordField: "pwd",
		Timeout:       c.timeout,
		Insecure:      c.insecure,
		Logf:          c.logger(),
	})
	if err != nil {
		return nil, err
	}
	if err := sess.Login(ctx); err != nil {
		return nil, c.wrongFamilyHint(ctx, err)
	}
	d := prosafe.New(sess)
	d.Verify = !c.noVerify
	return d, nil
}

// wrongFamilyHint explains the most common login failure on this command path.
// A Plus switch closes the connection instead of answering 404 for
// /base/main_login.html, so the ProSAFE login surfaces as a bare "EOF" that
// reads like a network fault. One unauthenticated request to the root page
// tells the two apart, and only runs when the failure was at that level.
func (c *connFlags) wrongFamilyHint(ctx context.Context, err error) error {
	if !looksLikeTransportDrop(err) {
		return err
	}
	res, perr := detect.Probe(ctx, c.host, detect.Options{Timeout: c.timeout, Insecure: c.insecure})
	if perr != nil || res.Family != detect.Plus {
		return err
	}
	return fmt.Errorf("%w\n\nthis address answers the Plus family, not ProSAFE 5.4.\n"+
		"use the plus commands instead:\n  netgear-cli plus info --host %s\n  netgear-cli plus login %s",
		err, c.host, c.host)
}

// looksLikeTransportDrop reports whether the error is the connection ending
// rather than the switch rejecting the credentials. Only that kind of failure
// is worth a second request.
func looksLikeTransportDrop(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{"eof", "connection reset", "broken pipe", "connection refused"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func (c *connFlags) logger() func(string, ...any) {
	if !c.verbose {
		return nil
	}
	return func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	}
}

func newFlagSet(name, summary, usageLine string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s\n\n%s\n\nFlags:\n", usageLine, summary)
		fs.PrintDefaults()
	}
	return fs
}

func parse(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	return 0, true
}

// --- info ----------------------------------------------------------------

func runInfo(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	mode := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode = args[0]
		args = args[1:]
	}
	switch mode {
	case "show", "set":
	default:
		fmt.Fprintf(stderr, "netgear-cli info: unknown subcommand %q (want show or set)\n", mode)
		return 2
	}
	fs := newFlagSet("info "+mode, infoSummary(mode), infoUsage(mode))
	var c connFlags
	c.register(fs)
	name := fs.String("name", "", "system name, up to 31 characters")
	location := fs.String("location", "", "system location, up to 31 characters")
	contact := fs.String("contact", "", "system contact, up to 31 characters")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "info", err)
	}

	if mode == "set" {
		if !set["name"] && !set["location"] && !set["contact"] {
			return fail(stderr, "info set", errors.New("set needs --name, --location or --contact"))
		}
		change := prosafe.InfoChange{}
		if set["name"] {
			change.Name = name
		}
		if set["location"] {
			change.Location = location
		}
		if set["contact"] {
			change.Contact = contact
		}
		if err := d.SetInfo(ctx, change); err != nil {
			return fail(stderr, "info set", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "info set", struct {
				Command string `json:"command"`
				Applied bool   `json:"applied"`
			}{"info set", true})
		}
		fmt.Fprintln(stdout, "info set: updated (running configuration; use `netgear-cli save` to keep it)")
		return 0
	}

	info, err := d.Info(ctx)
	if err != nil {
		return fail(stderr, "info", err)
	}
	known := manifestNote(info)
	if c.json {
		return writeJSON(stdout, stderr, "info", struct {
			*prosafe.Info
			Manifest string `json:"manifest,omitempty"`
		}{info, known})
	}
	pairs := [][2]string{
		{"model", info.Model},
		{"firmware", info.Firmware},
		{"boot", info.Boot},
		{"serial", info.Serial},
		{"mac", info.MAC},
		{"name", info.Name},
		{"location", info.Location},
		{"contact", info.Contact},
		{"uptime", info.Uptime},
		{"sysObjectID", info.SysObjectID},
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, p := range pairs {
		if p[1] != "" {
			fmt.Fprintf(tw, "%s\t%s\n", p[0], p[1])
		}
	}
	tw.Flush()
	if known != "" {
		fmt.Fprintf(stdout, "manifest\t%s\n", known)
	}
	return 0
}

func infoSummary(mode string) string {
	if mode == "set" {
		return "Change the system name, location or contact.\n" +
			"The change lands in the running configuration only until `netgear-cli save` is run."
	}
	return "Read the system identity and firmware versions."
}

func infoUsage(mode string) string {
	if mode == "set" {
		return "netgear-cli info set --host <address> --name core-switch [--location \"rack 4\"]"
	}
	return "netgear-cli info show --host <address>"
}

// manifestNote says how the manifest classifies the model it just read.
func manifestNote(info *prosafe.Info) string {
	m, err := manifest.LoadBytes(manifest.Builtin())
	if err != nil {
		return ""
	}
	md := m.Match(info.Model, info.SysObjectID)
	if md == nil {
		return "unknown model"
	}
	return fmt.Sprintf("%s (%s)", md.Name, md.Status)
}

// --- ports ---------------------------------------------------------------

func runPorts(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	mode := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode = args[0]
		args = args[1:]
	}
	switch mode {
	case "show", "set":
	default:
		fmt.Fprintf(stderr, "netgear-cli ports: unknown subcommand %q (want show or set)\n", mode)
		return 2
	}
	fs := newFlagSet("ports "+mode, portsSummary(mode), portsUsage(mode))
	var c connFlags
	var selected stringList
	c.register(fs)
	fs.Var(&selected, "port", "port to act on, repeatable; also accepts g1,g2 and g1-g4")
	var (
		admin = fs.String("admin", "", "admin mode: enable or disable")
		desc  = fs.String("description", "", "port description, up to 64 characters")
		speed = fs.String("speed", "", "speed: auto, 10-half, 10-full, 100-half, 100-full, 1000-full")
		trap  = fs.String("trap", "", "link trap: enable or disable")
		frame = fs.Int("frame-size", 0, "maximum frame size in bytes, for example 1518 or 9216")
	)
	if code, ok := parse(fs, args); !ok {
		return code
	}
	descSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "description" {
			descSet = true
		}
	})
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "ports", err)
	}

	if mode == "set" {
		if len(selected) == 0 {
			return fail(stderr, "ports set", errors.New("set needs at least one --port"))
		}
		if *admin == "" && !descSet && *speed == "" && *trap == "" && *frame == 0 {
			return fail(stderr, "ports set", errors.New("set needs --admin, --description, --speed, --trap or --frame-size"))
		}
		ports, err := prosafe.ParsePortList(selected)
		if err != nil {
			return fail(stderr, "ports set", err)
		}
		change := prosafe.PortChange{Admin: *admin, Speed: *speed, Trap: *trap, FrameSize: *frame}
		if descSet {
			change.Description = desc
		}
		if err := d.SetPorts(ctx, ports, change); err != nil {
			return fail(stderr, "ports set", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "ports set", struct {
				Command string   `json:"command"`
				Ports   []string `json:"ports"`
				Applied bool     `json:"applied"`
			}{"ports set", ports, true})
		}
		fmt.Fprintf(stdout, "ports set: %s updated (running configuration; use `netgear-cli save` to keep it)\n",
			strings.Join(ports, ","))
		return 0
	}

	ports, err := d.Ports(ctx)
	if err != nil {
		return fail(stderr, "ports", err)
	}
	if len(selected) > 0 {
		want, err := prosafe.ParsePortList(selected)
		if err != nil {
			return fail(stderr, "ports", err)
		}
		ports = filterPorts(ports, want)
	}
	if c.json {
		return writeJSON(stdout, stderr, "ports", struct {
			Command string         `json:"command"`
			Count   int            `json:"count"`
			Ports   []prosafe.Port `json:"ports"`
		}{"ports", len(ports), ports})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tADMIN\tSPEED\tPHYSICAL\tLINK\tFRAME\tDESCRIPTION")
	for _, p := range ports {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			p.Name, dash(p.Admin), dash(p.Speed), dash(p.Physical),
			dash(p.Link), dash(p.FrameSize), dash(p.Description))
	}
	tw.Flush()
	return 0
}

func portsSummary(mode string) string {
	if mode == "set" {
		return "Change the admin state, description, speed, link trap or frame size of a batch of ports.\n" +
			"The change lands in the running configuration only until `netgear-cli save` is run."
	}
	return "List port state as the switch reports it."
}

func portsUsage(mode string) string {
	if mode == "set" {
		return "netgear-cli ports set --host <address> --port g1 --admin disable [--speed 100-full]"
	}
	return "netgear-cli ports show --host <address> [--port g1,g2]"
}

func filterPorts(rows []prosafe.Port, want []string) []prosafe.Port {
	keep := map[string]bool{}
	for _, w := range want {
		keep[strings.ToLower(w)] = true
	}
	var out []prosafe.Port
	for _, p := range rows {
		if keep[strings.ToLower(p.Name)] {
			out = append(out, p)
		}
	}
	return out
}

// --- diagnostics ---------------------------------------------------------

func runNeighbors(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("neighbors", "List devices seen by LLDP and the local port they are on.",
		"netgear-cli neighbors --host <address> [--port g1,g2]")
	var c connFlags
	var selected stringList
	c.register(fs)
	fs.Var(&selected, "port", "only these local ports, repeatable; also accepts g1,g2")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "neighbors", err)
	}
	rows, err := d.Neighbors(ctx)
	if err != nil {
		return fail(stderr, "neighbors", err)
	}
	if len(selected) > 0 {
		want, err := prosafe.ParsePortList(selected)
		if err != nil {
			return fail(stderr, "neighbors", err)
		}
		keep := map[string]bool{}
		for _, w := range want {
			keep[strings.ToLower(w)] = true
		}
		var filtered []prosafe.Neighbor
		for _, n := range rows {
			if keep[strings.ToLower(n.LocalPort)] {
				filtered = append(filtered, n)
			}
		}
		rows = filtered
	}
	if c.json {
		return writeJSON(stdout, stderr, "neighbors", struct {
			Command   string             `json:"command"`
			Count     int                `json:"count"`
			Neighbors []prosafe.Neighbor `json:"neighbors"`
		}{"neighbors", len(rows), rows})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tCHASSIS ID\tPORT ID\tSYSTEM NAME")
	for _, n := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", n.LocalPort, dash(n.ChassisID), dash(n.PortID), dash(n.SystemName))
	}
	tw.Flush()
	return 0
}

func runMACs(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("macs", "List the switch's forwarding database: which MAC is on which port.",
		"netgear-cli macs --host <address> [--port g1] [--vlan 10]")
	var c connFlags
	var selected stringList
	c.register(fs)
	fs.Var(&selected, "port", "only these ports, repeatable; also accepts g1,g2")
	vlan := fs.Int("vlan", 0, "only this VLAN")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "macs", err)
	}
	rows, err := d.MACs(ctx)
	if err != nil {
		return fail(stderr, "macs", err)
	}
	keep := map[string]bool{}
	if len(selected) > 0 {
		want, err := prosafe.ParsePortList(selected)
		if err != nil {
			return fail(stderr, "macs", err)
		}
		for _, w := range want {
			keep[strings.ToLower(w)] = true
		}
	}
	if len(selected) > 0 || *vlan > 0 {
		var filtered []prosafe.MACEntry
		for _, e := range rows {
			if len(keep) > 0 && !keep[strings.ToLower(e.Port)] {
				continue
			}
			if *vlan > 0 && e.VLAN != *vlan {
				continue
			}
			filtered = append(filtered, e)
		}
		rows = filtered
	}
	if c.json {
		return writeJSON(stdout, stderr, "macs", struct {
			Command string             `json:"command"`
			Count   int                `json:"count"`
			Entries []prosafe.MACEntry `json:"entries"`
		}{"macs", len(rows), rows})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VLAN\tMAC\tPORT\tSTATUS")
	for _, e := range rows {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", e.VLAN, e.MAC, dash(e.Port), dash(e.Status))
	}
	tw.Flush()
	return 0
}

func runARP(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("arp", "List the switch's ARP cache.",
		"netgear-cli arp --host <address>")
	var c connFlags
	c.register(fs)
	if code, ok := parse(fs, args); !ok {
		return code
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "arp", err)
	}
	rows, err := d.ARP(ctx)
	if err != nil {
		return fail(stderr, "arp", err)
	}
	if c.json {
		return writeJSON(stdout, stderr, "arp", struct {
			Command string             `json:"command"`
			Count   int                `json:"count"`
			Entries []prosafe.ARPEntry `json:"entries"`
		}{"arp", len(rows), rows})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tMAC\tPORT")
	for _, e := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", e.IP, dash(e.MAC), dash(e.Port))
	}
	tw.Flush()
	return 0
}

func runCableTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("cabletest", "Run the switch's cable diagnostic and show pair length and faults.\n"+
		"The firmware runs the test while it renders the page, so this takes a few seconds per port.",
		"netgear-cli cabletest --host <address> [--port g1,g2]")
	var c connFlags
	var selected stringList
	c.register(fs)
	fs.Var(&selected, "port", "only these ports, repeatable; also accepts g1,g2")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "cabletest", err)
	}
	rows, err := d.CableTest(ctx)
	if err != nil {
		return fail(stderr, "cabletest", err)
	}
	if len(selected) > 0 {
		want, err := prosafe.ParsePortList(selected)
		if err != nil {
			return fail(stderr, "cabletest", err)
		}
		keep := map[string]bool{}
		for _, w := range want {
			keep[strings.ToLower(w)] = true
		}
		var filtered []prosafe.CableResult
		for _, r := range rows {
			if keep[strings.ToLower(r.Port)] {
				filtered = append(filtered, r)
			}
		}
		rows = filtered
	}
	if c.json {
		return writeJSON(stdout, stderr, "cabletest", struct {
			Command string                `json:"command"`
			Count   int                   `json:"count"`
			Ports   []prosafe.CableResult `json:"ports"`
		}{"cabletest", len(rows), rows})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tSTATUS\tLENGTH\tFAILURE")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Port, dash(r.Status), dash(r.Length), dash(r.Failure))
	}
	tw.Flush()
	return 0
}

func runStats(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("stats", "Show the switch's detailed counters for one interface.",
		"netgear-cli stats --host <address> [--port g1] [--counter \"Octets Received\"]")
	var c connFlags
	c.register(fs)
	port := fs.String("port", "", "interface to read; default is the first one the page picks")
	counter := fs.String("counter", "", "only this counter, by label")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "stats", err)
	}
	stats, err := d.Stats(ctx, *port)
	if err != nil {
		return fail(stderr, "stats", err)
	}
	if *counter != "" {
		v, ok := stats.Counter(*counter)
		if !ok {
			return fail(stderr, "stats", fmt.Errorf("no counter named %q", *counter))
		}
		if c.json {
			return writeJSON(stdout, stderr, "stats", struct {
				Command string `json:"command"`
				Port    string `json:"port"`
				Counter string `json:"counter"`
				Value   string `json:"value"`
			}{"stats", stats.Port, *counter, v})
		}
		fmt.Fprintf(stdout, "%s\t%s\n", *counter, v)
		return 0
	}
	if c.json {
		return writeJSON(stdout, stderr, "stats", struct {
			Command string             `json:"command"`
			Stats   *prosafe.PortStats `json:"stats"`
		}{"stats", stats})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "interface\t%s\n", dash(stats.Port))
	if stats.Cleared != "" {
		fmt.Fprintf(tw, "cleared\t%s ago\n", stats.Cleared)
	}
	tw.Flush()
	fmt.Fprintln(stdout)
	tw = tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, c := range stats.Counters {
		fmt.Fprintf(tw, "%s\t%s\n", c.Name, c.Value)
	}
	tw.Flush()
	return 0
}

// --- PoE -----------------------------------------------------------------

func runPoE(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	mode := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode = args[0]
		args = args[1:]
	}
	switch mode {
	case "show", "set", "cycle", "traps":
	default:
		fmt.Fprintf(stderr, "netgear-cli poe: unknown subcommand %q (want show, set, cycle or traps)\n", mode)
		return 2
	}
	fs := newFlagSet("poe "+mode, poeSummary(mode), poeUsage(mode))
	var c connFlags
	var ports stringList
	c.register(fs)
	if mode != "traps" {
		fs.Var(&ports, "port", "port to act on, repeatable; also accepts g1,g2 and g1-g4")
	}
	var (
		admin     = fs.String("admin", "", "admin mode: enable or disable")
		priority  = fs.String("priority", "", "priority: high, medium or low")
		detect    = fs.String("detection", "", "detection: legacy, 2point, 4point, 2point-legacy, 4point-legacy")
		limitType = fs.String("limit-type", "", "power limit type: class, user or none")
		limit     = fs.Int("limit", 0, "user power limit in milliwatts")
		wait      = fs.Duration("wait", 5*time.Second, "how long cycle leaves the port off")
		force     = fs.Bool("force", false, "cycle even when the port is delivering power")
		state     = fs.String("state", "", "traps state: enable or disable")
	)
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if mode == "traps" && *state == "" {
		return fail(stderr, "poe traps", errors.New("traps needs --state enable or disable"))
	}
	if mode == "set" {
		if len(ports) == 0 {
			return fail(stderr, "poe set", errors.New("set needs at least one --port"))
		}
		if *admin == "" && *priority == "" && *detect == "" && *limitType == "" && *limit == 0 {
			return fail(stderr, "poe set", errors.New("set needs --admin, --priority, --detection, --limit-type or --limit"))
		}
	}
	if mode == "cycle" && len(ports) == 0 {
		return fail(stderr, "poe cycle", errors.New("cycle needs at least one --port"))
	}

	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "poe", err)
	}

	switch mode {
	case "set":
		change := prosafe.PoEChange{
			Admin: *admin, Priority: *priority, Detection: *detect,
			LimitType: *limitType, LimitmW: *limit,
		}
		if err := d.SetPoE(ctx, ports, change); err != nil {
			return fail(stderr, "poe set", err)
		}
		want, err := prosafe.ParsePortList(ports)
		if err != nil {
			return fail(stderr, "poe set", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "poe set", struct {
				Command string   `json:"command"`
				Ports   []string `json:"ports"`
				Applied bool     `json:"applied"`
			}{"poe set", want, true})
		}
		fmt.Fprintf(stdout, "poe set: %s updated\n", strings.Join(want, ","))
		return 0

	case "cycle":
		res, err := d.CyclePoE(ctx, ports, prosafe.PoECycleOptions{Wait: *wait, Force: *force})
		if err != nil {
			return fail(stderr, "poe cycle", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "poe cycle", struct {
				Command string                 `json:"command"`
				Count   int                    `json:"count"`
				Ports   []prosafe.PoECyclePort `json:"ports"`
			}{"poe cycle", len(res), res})
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tADMIN\tSTATUS\tPOWER")
		for _, p := range res {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%.2f W\n", p.Port, dash(p.FinalAdmin), dash(p.Status), p.PowerW)
		}
		tw.Flush()
		return 0

	case "traps":
		if err := d.SetPoETraps(ctx, *state); err != nil {
			return fail(stderr, "poe traps", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "poe traps", struct {
				Command string `json:"command"`
				State   string `json:"state"`
				Applied bool   `json:"applied"`
			}{"poe traps", *state, true})
		}
		fmt.Fprintf(stdout, "poe traps: %s\n", strings.ToLower(*state))
		return 0
	}

	poe, err := d.PoE(ctx)
	if err != nil {
		return fail(stderr, "poe", err)
	}
	if len(ports) > 0 {
		want, err := prosafe.ParsePortList(ports)
		if err != nil {
			return fail(stderr, "poe", err)
		}
		poe.Ports = filterPoEPorts(poe.Ports, want)
	}
	if c.json {
		return writeJSON(stdout, stderr, "poe", struct {
			Command string       `json:"command"`
			Count   int          `json:"count"`
			PoE     *prosafe.PoE `json:"poe"`
		}{"poe", len(poe.Ports), poe})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "power\t%s\n", dash(poe.Power))
	fmt.Fprintf(tw, "budget\t%.1f W\n", poe.NominalW)
	fmt.Fprintf(tw, "threshold\t%.1f W\n", poe.ThresholdW)
	fmt.Fprintf(tw, "consumed\t%.1f W\n", poe.ConsumedW)
	fmt.Fprintf(tw, "traps\t%s\n", dash(poe.Traps))
	tw.Flush()
	fmt.Fprintln(stdout)
	tw = tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tADMIN\tCLASS\tPRIORITY\tVOLTAGE\tCURRENT\tPOWER\tSTATUS")
	for _, p := range poe.Ports {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%.1f V\t%.0f mA\t%.2f W\t%s\n",
			p.Port, dash(p.Admin), dash(p.Class), dash(p.Priority),
			p.VoltageV, p.CurrentmA, p.PowerW, dash(p.Status))
	}
	tw.Flush()
	return 0
}

func poeSummary(mode string) string {
	switch mode {
	case "set":
		return "Change PoE settings on a batch of ports."
	case "cycle":
		return "Power a PoE port off and back on to reboot the attached device."
	case "traps":
		return "Enable or disable the global PoE trap pair."
	}
	return "Show power-over-ethernet state as the switch reports it."
}

func poeUsage(mode string) string {
	switch mode {
	case "set":
		return "netgear-cli poe set --host <address> --port g1 --admin disable [--priority low]"
	case "cycle":
		return "netgear-cli poe cycle --host <address> --port g1 [--wait 5s] [--force]"
	case "traps":
		return "netgear-cli poe traps --host <address> --state disable"
	}
	return "netgear-cli poe --host <address> [--port g1,g2]"
}

func filterPoEPorts(rows []prosafe.PoEPort, want []string) []prosafe.PoEPort {
	keep := map[string]bool{}
	for _, w := range want {
		keep[strings.ToLower(w)] = true
	}
	var out []prosafe.PoEPort
	for _, p := range rows {
		if keep[strings.ToLower(p.Port)] {
			out = append(out, p)
		}
	}
	return out
}

// --- VLANs ---------------------------------------------------------------

func runVLAN(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	mode := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode = args[0]
		args = args[1:]
	}
	switch mode {
	case "list", "members", "set", "add", "delete":
	default:
		fmt.Fprintf(stderr, "netgear-cli vlan: unknown subcommand %q (want list, members, set, add or delete)\n", mode)
		return 2
	}
	fs := newFlagSet("vlan "+mode, vlanSummary(mode), vlanUsage(mode))
	var c connFlags
	c.register(fs)
	var (
		ports stringList
		vlan  = fs.Int("vlan", 0, "VLAN id, 1..4093")
		state = fs.String("state", "", "membership to set: tagged, untagged or blocked")
		name  = fs.String("name", "", "VLAN name for add, up to 32 characters")
	)
	if mode == "members" || mode == "set" {
		fs.Var(&ports, "port", "port to act on, repeatable; also accepts g1,g2 and g1-g4")
	}
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if mode != "list" && *vlan == 0 {
		return fail(stderr, "vlan", errors.New("--vlan is required"))
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "vlan", err)
	}

	switch mode {
	case "list":
		vlans, err := d.VLANs(ctx)
		if err != nil {
			return fail(stderr, "vlan", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "vlan", struct {
				Command string         `json:"command"`
				Count   int            `json:"count"`
				VLANs   []prosafe.VLAN `json:"vlans"`
			}{"vlan.list", len(vlans), vlans})
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "VLAN\tNAME\tTYPE")
		for _, v := range vlans {
			fmt.Fprintf(tw, "%d\t%s\t%s\n", v.ID, dash(v.Name), dash(v.Type))
		}
		tw.Flush()
		return 0

	case "add":
		if err := d.AddVLAN(ctx, *vlan, *name); err != nil {
			return fail(stderr, "vlan add", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "vlan add", struct {
				Command string `json:"command"`
				VLAN    int    `json:"vlan"`
				Name    string `json:"name"`
				Applied bool   `json:"applied"`
			}{"vlan.add", *vlan, *name, true})
		}
		fmt.Fprintf(stdout, "VLAN %d added (running configuration; use `netgear-cli save` to keep it)\n", *vlan)
		return 0

	case "delete":
		if err := d.DeleteVLAN(ctx, *vlan); err != nil {
			return fail(stderr, "vlan delete", err)
		}
		if c.json {
			return writeJSON(stdout, stderr, "vlan delete", struct {
				Command string `json:"command"`
				VLAN    int    `json:"vlan"`
				Applied bool   `json:"applied"`
			}{"vlan.delete", *vlan, true})
		}
		fmt.Fprintf(stdout, "VLAN %d deleted (running configuration; use `netgear-cli save` to keep it)\n", *vlan)
		return 0

	case "members":
		members, err := d.Members(ctx, *vlan)
		if err != nil {
			return fail(stderr, "vlan", err)
		}
		if len(ports) > 0 {
			want, err := prosafe.ParsePortList(ports)
			if err != nil {
				return fail(stderr, "vlan", err)
			}
			members = filterMembers(members, want)
		}
		if c.json {
			return writeJSON(stdout, stderr, "vlan", struct {
				Command string           `json:"command"`
				VLAN    int              `json:"vlan"`
				Count   int              `json:"count"`
				Ports   []prosafe.Member `json:"ports"`
			}{"vlan.members", *vlan, len(members), members})
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tSTATE")
		for _, m := range members {
			fmt.Fprintf(tw, "%s\t%s\n", m.Port, m.State)
		}
		tw.Flush()
		return 0
	}

	// set
	if len(ports) == 0 {
		return fail(stderr, "vlan", errors.New("set needs at least one --port"))
	}
	if *state == "" {
		return fail(stderr, "vlan", errors.New("set needs --state tagged, untagged or blocked"))
	}
	selected, err := prosafe.ParsePortList(ports)
	if err != nil {
		return fail(stderr, "vlan", err)
	}
	changes := make([]prosafe.MemberChange, 0, len(selected))
	for _, p := range selected {
		changes = append(changes, prosafe.MemberChange{Port: p, State: prosafe.MemberState(*state)})
	}
	if err := d.SetMembers(ctx, *vlan, changes); err != nil {
		return fail(stderr, "vlan", err)
	}
	if c.json {
		return writeJSON(stdout, stderr, "vlan", struct {
			Command string   `json:"command"`
			VLAN    int      `json:"vlan"`
			Applied bool     `json:"applied"`
			State   string   `json:"state"`
			Ports   []string `json:"ports"`
		}{"vlan.set", *vlan, true, *state, selected})
	}
	fmt.Fprintf(stdout, "VLAN %d: %s now %s (running configuration; use `netgear-cli save` to keep it)\n",
		*vlan, strings.Join(selected, ", "), *state)
	return 0
}

func vlanSummary(mode string) string {
	switch mode {
	case "members":
		return "Show which ports belong to a VLAN and how they are tagged."
	case "set":
		return "Tag, untag or block a batch of ports in one VLAN.\n" +
			"Blocking the port this CLI is talking through will drop the session."
	case "add":
		return "Create an empty VLAN.\n" +
			"The VLAN lands in the running configuration only until `netgear-cli save` is run."
	case "delete":
		return "Delete a VLAN and every port membership in it.\n" +
			"VLAN 1 is refused because it usually carries the management address."
	}
	return "List the configured VLANs."
}

func vlanUsage(mode string) string {
	switch mode {
	case "members":
		return "netgear-cli vlan members --host <address> --vlan 10 [--port g1,g2]"
	case "set":
		return "netgear-cli vlan set --host <address> --vlan 10 --port g1-g4 --state tagged"
	case "add":
		return "netgear-cli vlan add --host <address> --vlan 10 [--name office]"
	case "delete":
		return "netgear-cli vlan delete --host <address> --vlan 10"
	}
	return "netgear-cli vlan list --host <address>"
}

func filterMembers(rows []prosafe.Member, want []string) []prosafe.Member {
	keep := map[string]bool{}
	for _, w := range want {
		keep[strings.ToLower(w)] = true
	}
	var out []prosafe.Member
	for _, m := range rows {
		if keep[strings.ToLower(m.Port)] {
			out = append(out, m)
		}
	}
	return out
}

// --- pvid ----------------------------------------------------------------

func runPVID(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	mode := "show"
	if len(args) > 0 && (args[0] == "show" || args[0] == "set") {
		mode = args[0]
		args = args[1:]
	}
	fs := newFlagSet("pvid "+mode, pvidSummary(mode), pvidUsage(mode))
	var c connFlags
	c.register(fs)
	var (
		ports    stringList
		native   = fs.Int("native", 0, "port VLAN ID for the batch, 1..4093")
		admit    = fs.String("admit", "", "acceptable frame types: all or vlan")
		filter   = fs.String("filtering", "", "ingress filtering: Enable or Disable")
		priority = fs.Int("priority", -1, "port priority, 0..7")
	)
	fs.Var(&ports, "port", "port to change, repeatable; also accepts g1,g2 and g1-g4")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "pvid", err)
	}

	if mode == "show" {
		rows, err := d.PVIDs(ctx)
		if err != nil {
			return fail(stderr, "pvid", err)
		}
		if len(ports) > 0 {
			want, err := prosafe.ParsePortList(ports)
			if err != nil {
				return fail(stderr, "pvid", err)
			}
			rows = filterPVIDs(rows, want)
		}
		if c.json {
			return writeJSON(stdout, stderr, "pvid", struct {
				Command string         `json:"command"`
				Count   int            `json:"count"`
				Ports   []prosafe.PVID `json:"ports"`
			}{"pvid", len(rows), rows})
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tPVID\tCURRENT\tADMIT\tFILTERING\tPRIORITY")
		for _, p := range rows {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%s\t%s\t%d\n",
				p.Port, p.Configured, p.Current, dash(p.Admit), dash(p.Filtering), p.Priority)
		}
		tw.Flush()
		return 0
	}

	// set
	if len(ports) == 0 {
		return fail(stderr, "pvid", errors.New("set needs at least one --port"))
	}
	if *native == 0 && *admit == "" && *filter == "" && *priority < 0 {
		return fail(stderr, "pvid", errors.New("set needs --native, --admit, --filtering or --priority"))
	}
	selected, err := prosafe.ParsePortList(ports)
	if err != nil {
		return fail(stderr, "pvid", err)
	}
	change := prosafe.PVIDChange{Native: *native, Admit: *admit, Filtering: *filter}
	if *priority >= 0 {
		p := *priority
		change.Priority = &p
	}
	if err := d.SetPVID(ctx, selected, change); err != nil {
		return fail(stderr, "pvid", err)
	}
	if c.json {
		return writeJSON(stdout, stderr, "pvid", struct {
			Command string   `json:"command"`
			Applied bool     `json:"applied"`
			Saved   bool     `json:"saved"`
			Ports   []string `json:"ports"`
		}{"pvid", true, false, selected})
	}
	fmt.Fprintf(stdout, "applied to %s (running configuration; use `netgear-cli save` to keep it)\n",
		strings.Join(selected, ", "))
	return 0
}

func pvidSummary(mode string) string {
	if mode == "set" {
		return "Change the native VLAN, admit mode, ingress filtering or priority of a batch of ports.\n" +
			"The change lands in the running configuration only until `netgear-cli save` is run."
	}
	return "Show each port's configured and current PVID, admit mode, ingress filtering and priority."
}

func pvidUsage(mode string) string {
	if mode == "set" {
		return "netgear-cli pvid set --host <address> --port g1-g4 --native 10 [--admit vlan]"
	}
	return "netgear-cli pvid show --host <address> [--port g1,g2]"
}

func filterPVIDs(rows []prosafe.PVID, want []string) []prosafe.PVID {
	keep := map[string]bool{}
	for _, w := range want {
		keep[strings.ToLower(w)] = true
	}
	var out []prosafe.PVID
	for _, p := range rows {
		if keep[strings.ToLower(p.Port)] {
			out = append(out, p)
		}
	}
	return out
}

// --- save ----------------------------------------------------------------

func runSave(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("save", "Copy the running configuration to NVRAM so it survives a reboot.",
		"netgear-cli save --host <address> --yes")
	var c connFlags
	c.register(fs)
	yes := fs.Bool("yes", false, "confirm the save")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if !*yes {
		return fail(stderr, "save", errors.New("saving rewrites NVRAM: pass --yes to confirm"))
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "save", err)
	}
	if err := d.Save(ctx); err != nil {
		return fail(stderr, "save", err)
	}
	if c.json {
		return writeJSON(stdout, stderr, "save", struct {
			Command string `json:"command"`
			Saved   bool   `json:"saved"`
		}{"save", true})
	}
	fmt.Fprintln(stdout, "configuration saved")
	return 0
}

// --- reboot --------------------------------------------------------------

func runReboot(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("reboot", "Restart the switch and wait for it to answer again.\n"+
		"Anything not written with `netgear-cli save` is lost.",
		"netgear-cli reboot --host <address> --yes [--wait 2m]")
	var c connFlags
	c.register(fs)
	yes := fs.Bool("yes", false, "confirm the reboot")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the switch to answer again")
	noWait := fs.Bool("no-wait", false, "send the reboot and return without waiting")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if !*yes {
		return fail(stderr, "reboot", errors.New("rebooting drops every link: pass --yes to confirm"))
	}
	d, err := c.driver(ctx)
	if err != nil {
		return fail(stderr, "reboot", err)
	}
	if err := d.Reboot(ctx); err != nil {
		return fail(stderr, "reboot", err)
	}
	ready := false
	if !*noWait {
		if err := d.WaitReady(ctx, *wait); err != nil {
			return fail(stderr, "reboot", err)
		}
		ready = true
	}
	if c.json {
		return writeJSON(stdout, stderr, "reboot", struct {
			Command string `json:"command"`
			Sent    bool   `json:"sent"`
			Ready   bool   `json:"ready"`
		}{"reboot", true, ready})
	}
	if ready {
		fmt.Fprintln(stdout, "reboot sent; the switch is answering again")
	} else {
		fmt.Fprintln(stdout, "reboot sent")
	}
	return 0
}

// --- models --------------------------------------------------------------

func runModels(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("models", "List the models in the manifest and what the CLI can do with each.",
		"netgear-cli models [--status supported]")
	var (
		status  = fs.String("status", "", "only models with this status: supported, compatible, planned")
		jsonOut = fs.Bool("json", false, "print JSON")
	)
	if code, ok := parse(fs, args); !ok {
		return code
	}
	m, err := manifest.LoadBytes(manifest.Builtin())
	if err != nil {
		return fail(stderr, "models", err)
	}
	var rows []manifest.Model
	for _, md := range m.Models {
		if *status != "" && string(md.Status) != *status {
			continue
		}
		rows = append(rows, md)
	}
	if *jsonOut {
		return writeJSON(stdout, stderr, "models", struct {
			Command string           `json:"command"`
			Count   int              `json:"count"`
			Models  []manifest.Model `json:"models"`
		}{"models", len(rows), rows})
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MODEL\tSTATUS\tUI\tPORTS\tPOE\tSFP\tCAPABILITIES")
	for _, md := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
			md.Name, md.Status, dash(md.UIFamily), md.Ports, md.PoEPorts, md.SFP,
			dash(strings.Join(md.Capabilities, ",")))
	}
	tw.Flush()
	return 0
}

// --- discover ------------------------------------------------------------

func runDiscover(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("discover", "Find NETGEAR switches with NSDP. No credentials or device address needed.",
		"netgear-cli discover [flags]")
	var (
		iface   stringList
		unicast stringList
		timeout = fs.Duration("timeout", 8*time.Second, "how long to listen for answers")
		jsonOut = fs.Bool("json", false, "print JSON instead of a table")
		ssdp    = fs.Bool("ssdp", false, "also probe SSDP for access points and ReadyNAS")
		verbose = fs.Bool("verbose", false, "log probe progress to stderr")
	)
	fs.Var(&iface, "interface", "interface to probe (repeatable; default: every up IPv4 interface)")
	fs.Var(&unicast, "unicast", "address to probe directly (repeatable)")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	opt := discover.Options{Interfaces: iface, Unicast: unicast, Timeout: *timeout, SSDP: *ssdp}
	if *verbose {
		opt.Logf = func(format string, a ...any) {
			fmt.Fprintf(stderr, format+"\n", a...)
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, *timeout+5*time.Second)
	defer cancel()
	devices, err := discover.Run(runCtx, opt)
	if err != nil {
		return fail(stderr, "discover", err)
	}
	if *jsonOut {
		return writeJSON(stdout, stderr, "discover", struct {
			Command string            `json:"command"`
			Count   int               `json:"count"`
			Devices []discover.Device `json:"devices"`
		}{"discover", len(devices), devices})
	}
	printDevices(stdout, devices)
	return 0
}

func printDevices(w io.Writer, devices []discover.Device) {
	if len(devices) == 0 {
		fmt.Fprintln(w, "No NETGEAR devices answered. On a routed segment try --unicast <ip>;")
		fmt.Fprintln(w, "on a multi-homed host try --interface <name>.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MODEL\tNAME\tIP\tMAC\tFIRMWARE\tSERIAL\tIFACE")
	for _, d := range devices {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			dash(d.Model), dash(d.Name), dash(d.IP), dash(d.MAC),
			dash(d.Firmware), dash(d.Serial), dash(d.Interface))
	}
	tw.Flush()
}

// --- output helpers ------------------------------------------------------

func writeJSON(stdout, stderr io.Writer, name string, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(stderr, "netgear-cli %s: %v\n", name, err)
		return 1
	}
	return 0
}

func fail(stderr io.Writer, name string, err error) int {
	fmt.Fprintf(stderr, "netgear-cli %s: %v\n", name, err)
	return 1
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	if v == "" {
		return errors.New("empty value")
	}
	*s = append(*s, v)
	return nil
}
