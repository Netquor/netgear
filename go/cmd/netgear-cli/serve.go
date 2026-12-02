package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Netquor/netgear/go/internal/api"
	"github.com/Netquor/netgear/go/internal/prosafe"
	"github.com/Netquor/netgear/go/internal/webui"
)

const tokenEnv = "NETGEAR_PROXY_TOKEN"

// runServe starts the REST proxy and blocks until the context is cancelled.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("serve", "Serve a JSON REST interface over one or more switches.\n"+
		"Writes keep the switch's own form semantics, including the read-back check.",
		"netgear-cli serve --listen 127.0.0.1:8080 --switch core=192.0.2.10")
	var (
		listen   = fs.String("listen", "127.0.0.1:8080", "address to listen on; prefer loopback, the server holds switch passwords")
		host     = fs.String("host", "", "single switch to expose under the id \"default\"")
		switches stringList
		password = fs.String("password", "", "login password (default: $"+passwordEnv+", else prompt)")
		user     = fs.String("user", "", "login name, for firmware that has one")
		insecure = fs.Bool("insecure", false, "skip TLS verification")
		timeout  = fs.Duration("timeout", 20*time.Second, "per-request timeout towards the switch")
		token    = fs.String("token", "", "require this bearer token (default: $"+tokenEnv+", else no auth)")
		verbose  = fs.Bool("verbose", false, "log every request to stderr")
	)
	fs.Var(&switches, "switch", "id=host to expose, repeatable; a bare host is its own id")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if *host != "" {
		switches = append(switches, "default="+*host)
	}
	if len(switches) == 0 {
		return fail(stderr, "serve", errors.New("nothing to serve: pass --host <address> or --switch id=<address>"))
	}
	pw, err := resolvePassword(*password)
	if err != nil {
		return fail(stderr, "serve", err)
	}
	if *token == "" {
		*token = os.Getenv(tokenEnv)
	}
	if *token == "" {
		fmt.Fprintf(stderr, "warning: no --token and no %s; the proxy answers anything that can reach %s\n",
			tokenEnv, *listen)
	}
	var logf func(string, ...any)
	if *verbose {
		logf = func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }
	}

	targets := make([]api.Target, 0, len(switches))
	for _, spec := range switches {
		id, addr := switchSpec(spec)
		if addr == "" {
			return fail(stderr, "serve", fmt.Errorf("%q is not id=host or host", spec))
		}
		if _, dup := findTarget(targets, id); dup {
			return fail(stderr, "serve", fmt.Errorf("duplicate switch id %q", id))
		}
		targets = append(targets, api.Target{
			ID:   id,
			Host: addr,
			Connect: connectFunc(webui.Options{
				Host:      addr,
				Password:  pw,
				User:      *user,
				Timeout:   *timeout,
				Insecure:  *insecure,
				LoginPath: "/base/main_login.html",
				Logf:      logf,
			}),
		})
	}

	srv, err := api.New(targets, api.Options{Token: *token, Logf: logf})
	if err != nil {
		return fail(stderr, "serve", err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail(stderr, "serve", err)
	}
	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	fmt.Fprintf(stderr, "netgear-cli %s: serving %d switch(es) on http://%s\n",
		version, len(targets), ln.Addr())

	errc := make(chan error, 1)
	go func() { errc <- httpSrv.Serve(ln) }()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		return fail(stderr, "serve", err)
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
		return 0
	}
}

// switchSpec splits "id=host". A bare host uses itself as the id, with the
// characters that would confuse a URL path turned into dashes.
func switchSpec(spec string) (id, host string) {
	if id, host, ok := strings.Cut(spec, "="); ok {
		return strings.TrimSpace(id), strings.TrimSpace(host)
	}
	spec = strings.TrimSpace(spec)
	id = strings.NewReplacer(".", "-", ":", "-", "/", "-").Replace(spec)
	return id, spec
}

func findTarget(targets []api.Target, id string) (int, bool) {
	for i, t := range targets {
		if t.ID == id {
			return i, true
		}
	}
	return -1, false
}

// connectFunc logs in on first use. The session lives as long as the switch
// keeps it; the API layer reconnects when it does not.
func connectFunc(opt webui.Options) func(context.Context) (api.Driver, error) {
	return func(ctx context.Context) (api.Driver, error) {
		sess, err := webui.New(opt)
		if err != nil {
			return nil, err
		}
		if err := sess.Login(ctx); err != nil {
			return nil, err
		}
		return prosafe.New(sess), nil
	}
}
