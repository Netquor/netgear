// The configuration shell is a second way to drive the Plus family: log in
// once, edit a candidate configuration with word commands, look at the
// difference, and commit it.
//
// It exists because the flag commands each open and close a session, and this
// firmware drops a write when another manager renders a page in between. One
// session that stays open for the whole editing period removes that whole
// class of failure, and staging the edits means nothing is posted until the
// change has been read back on screen.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Netquor/netgear/go/internal/conf"
	"github.com/Netquor/netgear/go/internal/detect"
	"github.com/Netquor/netgear/go/internal/plus"
)

// loginArgs is the word grammar `plus login` takes, which is deliberately not
// the flag grammar: a host and `password <pw>` are the whole of it.
type loginArgs struct {
	host      string
	password  string
	transport string
	mac       string
	timeout   time.Duration
	verbose   bool
	noVerify  bool
}

func parseLoginArgs(args []string) (loginArgs, error) {
	a := loginArgs{transport: "auto", timeout: 15 * time.Second}
	next := func(i int, name string) (string, int, error) {
		if i+1 >= len(args) {
			return "", i, fmt.Errorf("%s needs a value", name)
		}
		return args[i+1], i + 1, nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		var (
			val string
			err error
			key = arg
		)
		if strings.HasPrefix(arg, "--") {
			if k, v, ok := strings.Cut(arg, "="); ok {
				key, val = k, v
			} else {
				switch arg {
				case "--verbose", "--no-verify":
					// handled below
				default:
					val, i, err = next(i, arg)
					if err != nil {
						return a, err
					}
				}
			}
		} else if arg == "password" || arg == "transport" || arg == "mac" || arg == "timeout" {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return a, fmt.Errorf("%s needs a value", arg)
			}
			key = "--" + arg
			val, i, err = next(i, arg)
			if err != nil {
				return a, err
			}
		}
		switch key {
		case "--password":
			a.password = val
		case "--transport":
			a.transport = val
		case "--mac":
			a.mac = val
		case "--timeout":
			d, perr := time.ParseDuration(val)
			if perr != nil {
				return a, fmt.Errorf("bad timeout %q", val)
			}
			a.timeout = d
		case "--verbose":
			a.verbose = true
		case "--no-verify":
			a.noVerify = true
		default:
			if strings.HasPrefix(arg, "-") {
				return a, fmt.Errorf("unknown flag %q", arg)
			}
			if a.host != "" {
				return a, fmt.Errorf("unexpected argument %q (the host is already %s)", arg, a.host)
			}
			a.host = arg
		}
	}
	if a.host == "" {
		return a, errors.New("no switch address: netgear-cli plus login <host>")
	}
	switch a.transport {
	case "", "auto", "web", "nsdp":
	default:
		return a, fmt.Errorf("unknown transport %q (want auto, web or nsdp)", a.transport)
	}
	return a, nil
}

func runPlusLogin(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// Ctrl-C cancels instead of killing the process, so the deferred Logout
	// below still runs. The switch has a small session table and a slot only
	// frees on logout, an idle timeout or a reboot.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()

	a, err := parseLoginArgs(args)
	if err != nil {
		return fail(stderr, "plus login", err)
	}
	if a.transport != "nsdp" {
		// One unauthenticated request names the family, so a 5.4 switch gives
		// an answer instead of an EOF from the wrong login path.
		res, perr := detect.Probe(ctx, a.host, detect.Options{Timeout: a.timeout})
		if perr == nil && res.Family != detect.Unknown && res.Family != detect.Plus {
			fmt.Fprintf(stderr, "netgear-cli plus login: %s serves the %s interface, not the Plus one\n\n", a.host, res.Family)
			fmt.Fprintf(stderr, "use: netgear-cli info --host %s\n", a.host)
			return 2
		}
	}
	pw := a.password
	if pw == "" {
		pw = os.Getenv(passwordEnv)
	}
	if pw == "" {
		pw, err = promptPassword(os.Stdin, stderr)
		if err != nil {
			return fail(stderr, "plus login", err)
		}
	}
	o := plus.Options{Host: a.host, Password: pw, MAC: a.mac, Timeout: a.timeout, NoVerify: a.noVerify}
	if a.verbose {
		o.Logf = func(format string, vals ...any) {
			fmt.Fprintf(stderr, format+"\n", vals...)
		}
	}
	b, err := plus.Open(ctx, a.transport, o)
	if err != nil {
		return fail(stderr, "plus login", err)
	}
	defer b.Logout(context.Background())

	info, err := b.Info(ctx)
	if err != nil {
		return fail(stderr, "plus login", err)
	}
	running, err := conf.Read(ctx, b)
	if err != nil {
		return fail(stderr, "plus login", err)
	}

	sh := &shell{
		ctx:         ctx,
		b:           b,
		host:        a.host,
		password:    pw,
		running:     running,
		candidate:   running.Clone(),
		in:          bufio.NewReader(os.Stdin),
		out:         stdout,
		errOut:      stderr,
		name:        promptName(info),
		interactive: isTerminal(os.Stdin),
	}
	sh.banner(info)
	sh.loop()
	return 0
}

// promptName is the device name in the prompt: the model, lowercased and
// without spaces, which is what makes a Cisco or VyOS prompt recognisable.
func promptName(info *plus.Info) string {
	name := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(info.Model), " ", ""))
	if name == "" {
		return "switch"
	}
	return name
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

type level struct {
	kind string // vlan, if, mirror
	name string
}

type shell struct {
	ctx         context.Context
	b           plus.Backend
	host        string
	password    string
	running     *conf.Config
	candidate   *conf.Config
	stack       []level
	in          *bufio.Reader
	lines       chan lineResult
	out         io.Writer
	errOut      io.Writer
	name        string
	interactive bool
	quit        bool
}

func (s *shell) banner(info *plus.Info) {
	fmt.Fprintf(s.out, "%s  %s  ·  %s  ·  %s\n",
		info.Model, info.Firmware, s.running.Summary(), s.b.Kind())
	fmt.Fprintf(s.out, "connected to %s as %s\n", s.host, s.name)
	fmt.Fprintf(s.out, "type help for commands; compare shows what changed, commit applies it\n")
	if s.running.Mode == conf.ModePortBased && len(s.running.Groups) > 0 {
		fmt.Fprintf(s.out, "note: this switch is in port-based mode; `set vlan` or `set pvid` moves it to 8021q and erases those groups\n")
	}
}

func (s *shell) prompt() string {
	label := "config"
	for _, l := range s.stack {
		switch l.kind {
		case "vlan":
			label += "-vlan-" + l.name
		case "if":
			label += "-if-" + l.name
		case "mirror":
			label += "-mirror"
		}
	}
	return s.name + "(" + label + ")# "
}

// loop reads commands until the session ends. The read runs in its own
// goroutine so an interrupt ends the session instead of waiting for a newline:
// the switch has a small session table, and a shell that is killed without
// logging out costs a slot that only a reboot or the idle timeout clears.
func (s *shell) loop() {
	lines := make(chan lineResult, 16)
	s.lines = lines
	go func() {
		defer close(lines)
		for {
			line, err := s.in.ReadString('\n')
			lines <- lineResult{line: line, err: err}
			if err != nil {
				return
			}
		}
	}()
	for !s.quit {
		fmt.Fprint(s.out, s.prompt())
		select {
		case <-s.ctx.Done():
			fmt.Fprintln(s.out)
			fmt.Fprintln(s.out, "session interrupted; logged out")
			return
		case r, ok := <-lines:
			if !ok {
				fmt.Fprintln(s.out)
				return
			}
			s.execute(strings.TrimSpace(r.line))
			if r.err != nil {
				fmt.Fprintln(s.out)
				return
			}
		}
	}
}

type lineResult struct {
	line string
	err  error
}

func (s *shell) errorf(format string, args ...any) {
	fmt.Fprintf(s.errOut, "error: "+format+"\n", args...)
}

// execute runs one line. Global verbs win over contextual ones so `show` and
// `commit` mean the same thing at every level.
func (s *shell) execute(line string) {
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	fields := strings.Fields(line)
	verb, rest := strings.ToLower(fields[0]), fields[1:]
	switch verb {
	case "help", "?":
		s.help()
	case "clear", "cls":
		// Only worth a sequence on a terminal; a piped log should stay readable.
		if s.interactive {
			fmt.Fprint(s.out, "\x1b[H\x1b[2J")
		}
	case "quit":
		s.quit = true
	case "exit":
		if len(s.stack) == 0 {
			s.quit = true
			return
		}
		s.stack = s.stack[:len(s.stack)-1]
	case "up":
		if len(s.stack) == 0 {
			s.errorf("already at the top")
			return
		}
		s.stack = s.stack[:len(s.stack)-1]
	case "top", "end":
		s.stack = nil
	case "set":
		s.cmdSet(rest)
	case "delete", "del":
		s.cmdDelete(rest)
	case "edit":
		s.cmdEdit(rest)
	case "show":
		s.cmdShow(rest)
	case "compare", "diff":
		s.cmdCompare()
	case "commit", "apply":
		s.cmdCommit(rest)
	case "discard", "reset":
		s.candidate = s.running.Clone()
		s.stack = nil
		fmt.Fprintln(s.out, "candidate reset to the running configuration")
	case "save":
		fmt.Fprintln(s.out, "the Plus firmware writes every applied change to flash immediately; commit is already persistent")
	case "export":
		s.cmdExport(rest)
	case "load":
		s.cmdLoad(rest)
	case "run":
		s.cmdRun(rest)
	default:
		if s.contextVerb(verb, rest) {
			return
		}
		s.errorf("unknown command %q; type help", fields[0])
	}
}

// --- set / delete / edit -------------------------------------------------

func (s *shell) cmdSet(rest []string) {
	if len(rest) == 0 {
		s.errorf("set what? try: set vlan 10 tagged g8")
		return
	}
	switch strings.ToLower(rest[0]) {
	case "vlan":
		s.setVLAN(rest[1:])
	case "pvid":
		if len(rest) != 3 {
			s.errorf("usage: set pvid <port> <vlan-id>")
			return
		}
		vid, err := strconv.Atoi(rest[2])
		if err != nil {
			s.errorf("%q is not a VLAN id", rest[2])
			return
		}
		ports, err := s.ports([]string{rest[1]})
		if err != nil {
			s.errorf("%v", err)
			return
		}
		s.must(s.candidate.SetPVID(ports[0], vid))
	case "interface", "if", "port":
		s.setInterface(rest[1:])
	case "mirror":
		s.setMirror(rest[1:])
	default:
		s.errorf("set %s: not a configuration node (vlan, pvid, interface, mirror)", rest[0])
	}
}

func (s *shell) setVLAN(rest []string) {
	if len(rest) == 0 {
		s.errorf("usage: set vlan mode <mode> | set vlan <vid> tagged|untagged|removed <ports>")
		return
	}
	if rest[0] == "mode" {
		if len(rest) != 2 {
			s.errorf("usage: set vlan mode port-based|8021q")
			return
		}
		s.must(s.candidate.SetVLANMode(rest[1]))
		return
	}
	id, err := strconv.Atoi(rest[0])
	if err != nil {
		s.errorf("%q is not a VLAN id", rest[0])
		return
	}
	if len(rest) < 2 {
		s.errorf("usage: set vlan %d tagged|untagged|removed <ports>", id)
		return
	}
	switch strings.ToLower(rest[1]) {
	case "name":
		s.errorf("the Plus firmware has no VLAN names; its own UI generates one")
	case "tagged", "untagged", "removed", "remove":
		ports, err := s.ports(rest[2:])
		if err != nil {
			s.errorf("%v", err)
			return
		}
		state := plus.MemberTagged
		switch strings.ToLower(rest[1]) {
		case "untagged":
			state = plus.MemberUntagged
		case "removed", "remove":
			state = plus.MemberNone
		}
		s.must(s.candidate.SetMembership(id, state, ports))
	default:
		s.errorf("set vlan %d: %q is not tagged, untagged, removed or name", id, rest[1])
	}
}

func (s *shell) setInterface(rest []string) {
	if len(rest) < 3 {
		s.errorf("usage: set interface <port> speed <speed> | flow <enable|disable>")
		return
	}
	ports, err := s.ports([]string{rest[0]})
	if err != nil {
		s.errorf("%v", err)
		return
	}
	s.applyInterface(ports, rest[1], rest[2])
}

func (s *shell) applyInterface(ports []string, key, val string) {
	for _, port := range ports {
		switch strings.ToLower(key) {
		case "speed":
			s.must(s.candidate.SetSpeed(port, val))
		case "flow":
			s.must(s.candidate.SetFlow(port, val))
		case "admin":
			s.errorf("this firmware has no per-port admin state; speed disable takes the port down")
		default:
			s.errorf("interface %s: %q is not speed or flow", port, key)
		}
	}
}

func (s *shell) setMirror(rest []string) {
	if len(rest) == 0 {
		s.errorf("usage: set mirror destination <port> | set mirror source <ports> | set mirror disable")
		return
	}
	switch strings.ToLower(rest[0]) {
	case "destination", "dest":
		ports, err := s.ports(rest[1:])
		if err != nil {
			s.errorf("%v", err)
			return
		}
		if len(ports) != 1 {
			s.errorf("mirroring has one destination port")
			return
		}
		s.must(s.candidate.SetMirrorDestination(ports[0]))
	case "source", "sources":
		ports, err := s.ports(rest[1:])
		if err != nil {
			s.errorf("%v", err)
			return
		}
		s.must(s.candidate.SetMirrorSources(ports))
	case "disable", "off":
		s.candidate.UnsetMirror()
	case "enable", "on":
		if s.candidate.Mirror.Destination == "" || len(s.candidate.Mirror.Sources) == 0 {
			s.errorf("set the destination and at least one source first")
			return
		}
		s.candidate.Mirror.Enabled = true
	default:
		s.errorf("set mirror: %q is not destination, source, enable or disable", rest[0])
	}
}

func (s *shell) cmdDelete(rest []string) {
	if len(rest) == 0 {
		s.errorf("delete what? try: delete vlan 10")
		return
	}
	switch strings.ToLower(rest[0]) {
	case "vlan":
		if len(rest) != 2 {
			s.errorf("usage: delete vlan <vid>")
			return
		}
		id, err := strconv.Atoi(rest[1])
		if err != nil {
			s.errorf("%q is not a VLAN id", rest[1])
			return
		}
		s.must(s.candidate.DeleteVLAN(id))
	case "pvid":
		if len(rest) != 2 {
			s.errorf("usage: delete pvid <port>   (puts the port back in VLAN 1)")
			return
		}
		ports, err := s.ports([]string{rest[1]})
		if err != nil {
			s.errorf("%v", err)
			return
		}
		s.must(s.candidate.SetPVID(ports[0], 1))
	case "mirror":
		s.candidate.UnsetMirror()
	default:
		s.errorf("delete %s: only vlan, pvid and mirror are deletable", rest[0])
	}
}

func (s *shell) cmdEdit(rest []string) {
	if len(rest) == 0 {
		s.errorf("edit what? try: edit vlan 10, edit interface g8, edit mirror")
		return
	}
	switch strings.ToLower(rest[0]) {
	case "vlan":
		if len(rest) != 2 {
			s.errorf("usage: edit vlan <vid>")
			return
		}
		id, err := strconv.Atoi(rest[1])
		if err != nil || id < 1 || id > 4094 {
			s.errorf("%q is not a VLAN id", rest[1])
			return
		}
		s.stack = []level{{kind: "vlan", name: strconv.Itoa(id)}}
	case "interface", "if", "port":
		if len(rest) != 2 {
			s.errorf("usage: edit interface <port>")
			return
		}
		ports, err := s.ports([]string{rest[1]})
		if err != nil {
			s.errorf("%v", err)
			return
		}
		s.stack = []level{{kind: "if", name: ports[0]}}
	case "mirror":
		s.stack = []level{{kind: "mirror"}}
	default:
		s.errorf("edit %s: only vlan, interface and mirror have a subtree", rest[0])
	}
}

// contextVerb runs the bare commands that only make sense inside a subtree,
// which is the part that feels like a Cisco session.
func (s *shell) contextVerb(verb string, rest []string) bool {
	if len(s.stack) == 0 {
		return false
	}
	top := s.stack[len(s.stack)-1]
	switch top.kind {
	case "vlan":
		id, _ := strconv.Atoi(top.name)
		switch verb {
		case "tagged", "untagged", "removed", "remove":
			ports, err := s.ports(rest)
			if err != nil {
				s.errorf("%v", err)
				return true
			}
			state := plus.MemberTagged
			switch verb {
			case "untagged":
				state = plus.MemberUntagged
			case "removed", "remove":
				state = plus.MemberNone
			}
			s.must(s.candidate.SetMembership(id, state, ports))
			return true
		case "name":
			s.errorf("the Plus firmware has no VLAN names; its own UI generates one")
			return true
		}
	case "if":
		switch verb {
		case "speed", "flow":
			if len(rest) != 1 {
				s.errorf("usage: %s <value>", verb)
				return true
			}
			s.applyInterface([]string{top.name}, verb, rest[0])
			return true
		}
	case "mirror":
		switch verb {
		case "destination", "dest":
			ports, err := s.ports(rest)
			if err != nil {
				s.errorf("%v", err)
				return true
			}
			if len(ports) != 1 {
				s.errorf("mirroring has one destination port")
				return true
			}
			s.must(s.candidate.SetMirrorDestination(ports[0]))
			return true
		case "source", "sources":
			ports, err := s.ports(rest)
			if err != nil {
				s.errorf("%v", err)
				return true
			}
			s.must(s.candidate.SetMirrorSources(ports))
			return true
		case "enable", "disable":
			if verb == "disable" {
				s.candidate.UnsetMirror()
				return true
			}
			if s.candidate.Mirror.Destination == "" || len(s.candidate.Mirror.Sources) == 0 {
				s.errorf("set the destination and at least one source first")
				return true
			}
			s.candidate.Mirror.Enabled = true
			return true
		}
	}
	return false
}

// --- show / compare / commit ---------------------------------------------

func (s *shell) cmdShow(rest []string) {
	what := "candidate"
	if len(rest) > 0 {
		what = strings.ToLower(rest[0])
	}
	switch what {
	case "candidate", "config", "configuration":
		if len(s.stack) > 0 && s.stack[0].kind == "vlan" {
			s.showVLAN(s.stack[0].name)
			return
		}
		fmt.Fprintln(s.out, "# candidate configuration")
		for _, line := range s.candidate.SetLines() {
			fmt.Fprintln(s.out, line)
		}
	case "running", "device":
		running, err := conf.Read(s.ctx, s.b)
		if err != nil {
			s.errorf("%v", err)
			return
		}
		s.running = running
		fmt.Fprintln(s.out, "# running configuration (just read from the switch)")
		for _, line := range running.SetLines() {
			fmt.Fprintln(s.out, line)
		}
		fmt.Fprintln(s.out, "# candidate unchanged; compare shows the difference")
	case "changes", "diff":
		s.cmdCompare()
	case "ports":
		s.showPorts()
	case "vlans":
		s.showVLANs()
	case "pvids":
		s.showPVIDs()
	case "mirror":
		fmt.Fprintf(s.out, "set mirror destination %s\n", orDash(s.candidate.Mirror.Destination))
		fmt.Fprintf(s.out, "set mirror source %s\n", orDash(conf.CompressPorts(s.candidate.Mirror.Sources)))
		fmt.Fprintf(s.out, "mirroring %s (candidate)\n", enabledWord(s.candidate.Mirror.Enabled))
	case "info":
		s.deviceCommand("info", nil)
	case "interfaces", "interface":
		s.showPorts()
	default:
		s.errorf("show %s: want candidate, running, changes, ports, vlans, pvids, mirror or info", what)
	}
}

func (s *shell) showVLAN(idText string) {
	id, _ := strconv.Atoi(idText)
	members, ok := s.candidate.VLANs[id]
	if !ok {
		fmt.Fprintf(s.out, "vlan %d is not in the candidate configuration\n", id)
		return
	}
	fmt.Fprintf(s.out, "vlan %d\n", id)
	for _, port := range s.candidate.Names() {
		switch members[port] {
		case plus.MemberTagged:
			fmt.Fprintf(s.out, "  %s tagged\n", port)
		case plus.MemberUntagged:
			fmt.Fprintf(s.out, "  %s untagged\n", port)
		}
	}
}

func (s *shell) showPorts() {
	ports, err := s.b.Ports(s.ctx)
	if err != nil {
		s.errorf("%v", err)
		return
	}
	tw := tabwriter.NewWriter(s.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tLINK\tLIVE SPEED\tSPEED (STAGED)\tFLOW (STAGED)")
	for _, p := range ports {
		speed, flow := "-", "-"
		if c, ok := s.candidate.Ports[p.Name]; ok {
			if c.Speed != "" && !strings.EqualFold(c.Speed, "Auto") {
				speed = conf.SpeedWord(c.Speed)
			}
			if c.Flow != "" {
				flow = strings.ToLower(c.Flow)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Status, p.Linked, speed, flow)
	}
	tw.Flush()
}

func (s *shell) showVLANs() {
	if s.candidate.Mode == conf.ModePortBased {
		if !s.candidate.GroupsKnown {
			fmt.Fprintln(s.out, "port-based mode; this transport cannot list the groups")
			return
		}
		if len(s.candidate.Groups) == 0 {
			fmt.Fprintln(s.out, "port-based mode; no groups configured")
			return
		}
		tw := tabwriter.NewWriter(s.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "GROUP\tPORTS")
		for i, g := range s.candidate.Groups {
			fmt.Fprintf(tw, "%d\t%s\n", i+1, conf.CompressPorts(g))
		}
		tw.Flush()
		fmt.Fprintln(s.out, "port-based mode; these groups are erased if the switch moves to 802.1q")
		return
	}
	ids := make([]int, 0, len(s.candidate.VLANs))
	for id := range s.candidate.VLANs {
		ids = append(ids, id)
	}
	sortInts(ids)
	if len(ids) == 0 {
		fmt.Fprintf(s.out, "no VLANs in the candidate configuration (mode %s)\n", s.candidate.Mode)
		return
	}
	tw := tabwriter.NewWriter(s.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VLAN\tTAGGED\tUNTAGGED")
	for _, id := range ids {
		members := s.candidate.VLANs[id]
		fmt.Fprintf(tw, "%d\t%s\t%s\n", id, memberPorts(s.candidate, members, plus.MemberTagged), memberPorts(s.candidate, members, plus.MemberUntagged))
	}
	tw.Flush()
	fmt.Fprintf(s.out, "vlan mode %s\n", s.candidate.Mode)
}

func memberPorts(c *conf.Config, members map[string]plus.MemberState, state plus.MemberState) string {
	var out []string
	for _, port := range c.Names() {
		if members[port] == state {
			out = append(out, port)
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return conf.CompressPorts(out)
}

func (s *shell) showPVIDs() {
	tw := tabwriter.NewWriter(s.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PORT\tPVID")
	for _, port := range s.candidate.Names() {
		vid := s.candidate.PVIDs[port]
		if vid == 0 {
			vid = 1
		}
		fmt.Fprintf(tw, "%s\t%d\n", port, vid)
	}
	tw.Flush()
}

func (s *shell) plan() *conf.Plan { return conf.Diff(s.running, s.candidate) }

func (s *shell) printPlan(p *conf.Plan) {
	order := []conf.Kind{conf.KindMode, conf.KindVLANAdd, conf.KindVLANMembers, conf.KindPVID, conf.KindVLANDelete, conf.KindPort, conf.KindMirror}
	for _, kind := range order {
		for _, c := range p.Changes {
			if c.Kind == kind {
				fmt.Fprintln(s.out, c.Text)
			}
		}
	}
	for _, w := range p.Warnings {
		fmt.Fprintf(s.out, "warning: %s\n", w)
	}
}

func (s *shell) cmdCompare() {
	p := s.plan()
	if p.Empty() {
		fmt.Fprintln(s.out, "no changes")
		return
	}
	s.printPlan(p)
	fmt.Fprintf(s.out, "%d change%s\n", len(p.Changes), plural(len(p.Changes)))
}

func (s *shell) cmdCommit(args []string) {
	if err := s.candidate.Validate(); err != nil {
		s.errorf("%v", err)
		return
	}
	p := s.plan()
	if p.Empty() {
		fmt.Fprintln(s.out, "no changes to commit")
		return
	}
	if err := p.Validate(); err != nil {
		s.errorf("%v", err)
		return
	}
	s.printPlan(p)
	if !s.confirm(fmt.Sprintf("Apply %d change%s?", len(p.Changes), plural(len(p.Changes))), len(p.Warnings) > 0, args) {
		fmt.Fprintln(s.out, "not applied")
		return
	}
	var applied int
	err := p.Apply(s.ctx, s.b, func(label string) {
		applied++
		fmt.Fprintf(s.out, "  %s\n", label)
	})
	if err != nil {
		fmt.Fprintf(s.errOut, "error after %d of %d changes: %v\n", applied, len(p.Changes), err)
		// Re-read rather than telling the user to: the candidate stays as it is,
		// so the next compare is against the switch as it now is and a retry
		// does not re-post the writes that already landed.
		if running, rerr := conf.Read(s.ctx, s.b); rerr == nil {
			s.running = running
			if rest := conf.Diff(running, s.candidate); rest.Empty() {
				s.candidate = running.Clone()
				fmt.Fprintln(s.errOut, "the switch matches the candidate now; nothing is staged")
				return
			} else {
				fmt.Fprintf(s.errOut, "%d change%s still staged; compare shows them\n", len(rest.Changes), plural(len(rest.Changes)))
			}
		} else {
			fmt.Fprintln(s.errOut, "the read-back failed too; run show running once the switch answers")
		}
		return
	}
	running, rerr := conf.Read(s.ctx, s.b)
	if rerr != nil {
		fmt.Fprintf(s.errOut, "applied, but the read-back failed: %v\n", rerr)
		fmt.Fprintln(s.errOut, "run show running to refresh")
		return
	}
	s.running = running
	s.candidate = running.Clone()
	fmt.Fprintf(s.out, "committed %d change%s\n", applied, plural(applied))
}

// confirm reads a yes/no answer. Risky plans need the whole word, so a stray
// "y" cannot erase a VLAN table.
func (s *shell) confirm(question string, strict bool, args []string) bool {
	for _, a := range args {
		switch strings.ToLower(a) {
		case "yes":
			return true
		case "no":
			return false
		}
	}
	if !s.interactive {
		fmt.Fprintln(s.out, "not applied: commit needs `commit yes` when input is not a terminal")
		return false
	}
	prompt := " [y/N] "
	if strict {
		prompt = " type `yes` to continue: "
	}
	fmt.Fprint(s.out, question+prompt)
	var line string
	if s.lines != nil {
		select {
		case <-s.ctx.Done():
			return false
		case r, ok := <-s.lines:
			if !ok {
				return false
			}
			line = r.line
		}
	} else if l, err := s.in.ReadString('\n'); err == nil || l != "" {
		line = l
	} else {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if strict {
		return answer == "yes"
	}
	return answer == "y" || answer == "yes"
}

// --- export / load / run -------------------------------------------------

func (s *shell) cmdExport(rest []string) {
	lines := s.candidate.SetLines()
	if len(rest) == 0 {
		for _, line := range lines {
			fmt.Fprintln(s.out, line)
		}
		return
	}
	path := rest[0]
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		s.errorf("%v", err)
		return
	}
	fmt.Fprintf(s.out, "wrote %d lines to %s\n", len(lines), path)
}

func (s *shell) cmdLoad(rest []string) {
	if len(rest) != 1 {
		s.errorf("usage: load <file>")
		return
	}
	data, err := os.ReadFile(rest[0])
	if err != nil {
		s.errorf("%v", err)
		return
	}
	var applied int
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "commit" || strings.HasPrefix(line, "commit ") {
			s.errorf("%s:%d: commit inside a file is not run; review with compare first", rest[0], i+1)
			return
		}
		s.execute(line)
		applied++
	}
	fmt.Fprintf(s.out, "loaded %d lines; run compare to review\n", applied)
}

func (s *shell) cmdRun(rest []string) {
	if len(rest) == 0 {
		s.errorf("usage: run <info|ports|stats|vlans|pvids|mirror|password|reboot|logout>")
		return
	}
	s.deviceCommand(strings.ToLower(rest[0]), rest[1:])
}

// deviceCommand runs a read or an operation against the switch right away,
// outside the candidate. It is the escape hatch for things the tree does not
// model, and for operations that are not configuration.
func (s *shell) deviceCommand(name string, rest []string) {
	ctx := s.ctx
	switch name {
	case "info":
		info, err := s.b.Info(ctx)
		if err != nil {
			s.errorf("%v", err)
			return
		}
		pairs := [][2]string{
			{"model", info.Model}, {"name", info.Name}, {"serial", info.Serial},
			{"mac", info.MAC}, {"firmware", info.Firmware}, {"ip", info.IP},
			{"mask", info.Mask}, {"gateway", info.Gateway}, {"dhcp", info.DHCP},
			{"transport", s.b.Kind()},
		}
		tw := tabwriter.NewWriter(s.out, 0, 4, 2, ' ', 0)
		for _, p := range pairs {
			if p[1] != "" {
				fmt.Fprintf(tw, "%s\t%s\n", p[0], p[1])
			}
		}
		tw.Flush()
	case "ports":
		s.showPorts()
	case "stats":
		stats, err := s.b.Stats(ctx)
		if err != nil {
			s.errorf("%v", err)
			return
		}
		tw := tabwriter.NewWriter(s.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "PORT\tRX BYTES\tTX BYTES\tCRC ERRORS")
		for _, st := range stats {
			fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n", st.Port, st.RxBytes, st.TxBytes, st.CRCPackets)
		}
		tw.Flush()
	case "vlans":
		s.showVLANs()
	case "pvids":
		s.showPVIDs()
	case "mirror":
		m, err := s.b.MirrorConfig(ctx)
		if err != nil {
			s.errorf("%v", err)
			return
		}
		fmt.Fprintf(s.out, "state\t%s\n", enabledWord(m.Enabled))
		if m.Destination != "" {
			fmt.Fprintf(s.out, "destination\t%s\n", m.Destination)
		}
		if len(m.Sources) > 0 {
			fmt.Fprintf(s.out, "sources\t%s\n", conf.CompressPorts(m.Sources))
		}
	case "password":
		if len(rest) != 1 {
			s.errorf("usage: run password <new-password>")
			return
		}
		if err := s.b.ChangePassword(ctx, s.password, rest[0]); err != nil {
			s.errorf("%v", err)
			return
		}
		s.password = rest[0]
		fmt.Fprintln(s.out, "password changed; the session keeps working until it ends")
	case "reboot":
		if !s.confirm("Reboot the switch now?", true, rest) {
			fmt.Fprintln(s.out, "not rebooted")
			return
		}
		fmt.Fprintln(s.out, "rebooting; the session ends when the switch goes down")
		if err := s.b.Reboot(ctx); err != nil {
			s.errorf("%v", err)
			return
		}
		s.quit = true
	case "logout":
		s.quit = true
	default:
		s.errorf("run %s: want info, ports, stats, vlans, pvids, mirror, password, reboot or logout", name)
	}
}

// --- small helpers -------------------------------------------------------

// ports expands the port words a command takes: g1, g1-g4, g1,g3-g5.
func (s *shell) ports(words []string) ([]string, error) {
	var specs []string
	for _, w := range words {
		for _, part := range strings.Split(w, ",") {
			if part = strings.TrimSpace(part); part != "" {
				specs = append(specs, part)
			}
		}
	}
	if len(specs) == 0 {
		return nil, errors.New("no ports named")
	}
	nums, err := plus.ParsePorts(specs)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(nums))
	for _, n := range nums {
		name := plus.PortName(n)
		if !s.candidate.HasPort(name) {
			return nil, fmt.Errorf("no port %s on this switch", name)
		}
		out = append(out, name)
	}
	return out, nil
}

// must reports an edit error without aborting the shell: a rejected value
// leaves the candidate exactly as it was.
func (s *shell) must(err error) {
	if err != nil {
		s.errorf("%v", err)
	}
}

func sortInts(v []int) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

func enabledWord(on bool) string {
	if on {
		return "enabled"
	}
	return "disabled"
}

func orDash(v string) string {
	if v == "" {
		return "-"
	}
	return v
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func (s *shell) help() {
	if len(s.stack) > 0 {
		top := s.stack[len(s.stack)-1]
		switch top.kind {
		case "vlan":
			fmt.Fprintf(s.out, `in vlan %s:
  tagged <ports>      make the ports tagged members
  untagged <ports>    make the ports untagged members
  removed <ports>     take the ports out of the VLAN
  show                this VLAN as staged
  exit | up | top
`, top.name)
		case "if":
			fmt.Fprintf(s.out, `in interface %s:
  speed <auto|disable|10m-half|10m-full|100m-half|100m-full>
  flow <enable|disable>
  show                all ports with the staged settings
  exit | up | top
`, top.name)
		case "mirror":
			fmt.Fprint(s.out, `in mirror:
  destination <port>
  source <ports>
  enable | disable
  exit | up | top
`)
		}
		return
	}
	fmt.Fprint(s.out, `configuration commands:
  set vlan mode port-based|8021q
  set vlan <vid> tagged|untagged|removed <ports>
  set pvid <port> <vid>
  set interface <port> speed <speed>
  set interface <port> flow <enable|disable>
  set mirror destination <port>
  set mirror source <ports>
  delete vlan <vid>
  delete pvid <port>
  delete mirror
  edit vlan <vid> | edit interface <port> | edit mirror

  show [candidate|running|changes|ports|vlans|pvids|mirror|info]
  compare                  the writes commit would post
  commit [yes]             apply them, then re-read the switch
  discard                  throw the candidate away
  export [file]            the candidate as set commands
  load <file>              replay set commands into the candidate
  run <command>            info, stats, password <new>, reboot, logout
  save                     explains why there is nothing to save
  clear | cls              clear the screen
  exit | quit

ports take g1, g1-g4 and g1,g3-g5.

naming a VLAN or a PVID on a port-based switch stages the move to 802.1q:
this firmware has no other way to have VLANs. compare shows the mode line and
what it erases, and commit then asks for the word yes before applying it.
`)
}
