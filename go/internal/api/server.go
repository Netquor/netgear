// Package api exposes a switch driver over HTTP.
//
// The switch's own interface is a set of HTML forms: one field per setting,
// hidden template rows, a magic Apply value, and 200 responses that sometimes
// mean nothing happened. That is workable for a browser and hostile to a
// script. This package keeps the form semantics server-side and serves the same
// operations as ordinary JSON requests, so a caller sends
//
//	PUT /v1/switches/core/pvid  {"ports":["g1-g4"],"native":10}
//
// and gets a result that already includes the read-back verification.
//
// Writes are serialized per switch: the firmware holds one session and answers
// concurrent form posts with whatever state it happens to have.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Netquor/netgear/go/internal/prosafe"
	"github.com/Netquor/netgear/go/internal/webui"
)

// Driver is the per-switch surface the API serves. It is an interface so the
// HTTP layer can be exercised without a switch.
type Driver interface {
	Info(ctx context.Context) (*prosafe.Info, error)
	Ports(ctx context.Context) ([]prosafe.Port, error)
	PoE(ctx context.Context) (*prosafe.PoE, error)
	SetPoE(ctx context.Context, ports []string, change prosafe.PoEChange) error
	SetPoETraps(ctx context.Context, state string) error
	CyclePoE(ctx context.Context, ports []string, opt prosafe.PoECycleOptions) ([]prosafe.PoECyclePort, error)
	VLANs(ctx context.Context) ([]prosafe.VLAN, error)
	Neighbors(ctx context.Context) ([]prosafe.Neighbor, error)
	MACs(ctx context.Context) ([]prosafe.MACEntry, error)
	ARP(ctx context.Context) ([]prosafe.ARPEntry, error)
	CableTest(ctx context.Context) ([]prosafe.CableResult, error)
	Stats(ctx context.Context, port string) (*prosafe.PortStats, error)
	AddVLAN(ctx context.Context, id int, name string) error
	DeleteVLAN(ctx context.Context, id int) error
	SetPorts(ctx context.Context, ports []string, change prosafe.PortChange) error
	SetInfo(ctx context.Context, change prosafe.InfoChange) error
	Reboot(ctx context.Context) error
	WaitReady(ctx context.Context, timeout time.Duration) error
	Members(ctx context.Context, vlan int) ([]prosafe.Member, error)
	SetMembers(ctx context.Context, vlan int, changes []prosafe.MemberChange) error
	PVIDs(ctx context.Context) ([]prosafe.PVID, error)
	SetPVID(ctx context.Context, ports []string, change prosafe.PVIDChange) error
	Save(ctx context.Context) error
}

// Target is one switch the API can reach.
type Target struct {
	// ID is the name used in the URL. It must be URL-safe.
	ID string
	// Host is the address shown in GET /v1/switches.
	Host string
	// Connect opens a logged-in session. It is called on the first request
	// and again after the switch drops the session.
	Connect func(ctx context.Context) (Driver, error)
}

// Options configures the HTTP layer.
type Options struct {
	// Token, when set, is required in Authorization: Bearer or ?token=.
	// The server holds switch passwords, so a token is the difference
	// between a local convenience and an open relay.
	Token string
	// Logf receives one line per request; nil discards them.
	Logf func(format string, args ...any)
}

// Server serves the REST interface for a set of switches.
type Server struct {
	entries map[string]*entry
	ids     []string
	token   string
	logf    func(string, ...any)
}

type entry struct {
	target  Target
	mu      sync.Mutex // one request at a time per switch
	driver  Driver
	connect func(context.Context) (Driver, error)
}

// New validates the targets and returns a server. Duplicate or empty ids are
// an error at construction time rather than a surprise on the first request.
func New(targets []Target, opt Options) (*Server, error) {
	if len(targets) == 0 {
		return nil, errors.New("api: no switches configured")
	}
	s := &Server{entries: map[string]*entry{}, token: opt.Token, logf: opt.Logf}
	for _, t := range targets {
		id := strings.TrimSpace(t.ID)
		if id == "" {
			return nil, errors.New("api: a switch id is required")
		}
		if _, dup := s.entries[id]; dup {
			return nil, fmt.Errorf("api: duplicate switch id %q", id)
		}
		if t.Connect == nil {
			return nil, fmt.Errorf("api: switch %q has no connector", id)
		}
		s.entries[id] = &entry{target: t, connect: t.Connect}
		s.ids = append(s.ids, id)
	}
	sort.Strings(s.ids)
	return s, nil
}

// Handler returns the HTTP handler, including auth and request logging.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/switches", s.listSwitches)
	mux.HandleFunc("GET /v1/switches/{id}", s.getSwitch)
	mux.HandleFunc("GET /v1/switches/{id}/info", s.getInfo)
	mux.HandleFunc("GET /v1/switches/{id}/ports", s.getPorts)
	mux.HandleFunc("GET /v1/switches/{id}/poe", s.getPoE)
	mux.HandleFunc("GET /v1/switches/{id}/neighbors", s.getNeighbors)
	mux.HandleFunc("GET /v1/switches/{id}/macs", s.getMACs)
	mux.HandleFunc("GET /v1/switches/{id}/arp", s.getARP)
	mux.HandleFunc("GET /v1/switches/{id}/cabletest", s.getCableTest)
	mux.HandleFunc("GET /v1/switches/{id}/stats", s.getStats)
	mux.HandleFunc("PUT /v1/switches/{id}/poe", s.putPoE)
	mux.HandleFunc("POST /v1/switches/{id}/poe/cycle", s.postPoECycle)
	mux.HandleFunc("PUT /v1/switches/{id}/poe/traps", s.putPoETraps)
	mux.HandleFunc("GET /v1/switches/{id}/pvid", s.getPVID)
	mux.HandleFunc("PUT /v1/switches/{id}/pvid", s.putPVID)
	mux.HandleFunc("GET /v1/switches/{id}/vlans", s.getVLANs)
	mux.HandleFunc("POST /v1/switches/{id}/vlans", s.postVLAN)
	mux.HandleFunc("DELETE /v1/switches/{id}/vlans/{vlan}", s.deleteVLAN)
	mux.HandleFunc("GET /v1/switches/{id}/vlans/{vlan}/members", s.getMembers)
	mux.HandleFunc("PUT /v1/switches/{id}/vlans/{vlan}/members", s.putMembers)
	mux.HandleFunc("PUT /v1/switches/{id}/ports", s.putPorts)
	mux.HandleFunc("PUT /v1/switches/{id}/info", s.putInfo)
	mux.HandleFunc("POST /v1/switches/{id}/reboot", s.postReboot)
	mux.HandleFunc("POST /v1/switches/{id}/save", s.postSave)
	return s.log(s.auth(mux))
}

func (s *Server) log(next http.Handler) http.Handler {
	if s.logf == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logf("%s %s -> %d", r.Method, r.URL.Path, rec.status)
	})
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) auth(next http.Handler) http.Handler {
	if s.token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		got = strings.TrimPrefix(got, "Bearer ")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="netgear-cli"`)
			writeError(w, http.StatusUnauthorized, "a bearer token is required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- targets -------------------------------------------------------------

func (s *Server) listSwitches(w http.ResponseWriter, _ *http.Request) {
	type row struct {
		ID   string `json:"id"`
		Host string `json:"host"`
	}
	out := make([]row, 0, len(s.ids))
	for _, id := range s.ids {
		out = append(out, row{id, s.entries[id].target.Host})
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "switches": out})
}

func (s *Server) getSwitch(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	// The identity costs a login, so it is only read when asked for.
	info, err := s.run(r.Context(), e, func(d Driver) (any, error) { return d.Info(r.Context()) })
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": e.target.ID, "host": e.target.Host, "info": info,
	})
}

func (s *Server) lookup(w http.ResponseWriter, r *http.Request) (*entry, bool) {
	id := r.PathValue("id")
	e, ok := s.entries[id]
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("no switch named %q", id))
		return nil, false
	}
	return e, true
}

// run serializes access to one switch and retries once on a dropped session.
func (s *Server) run(ctx context.Context, e *entry, fn func(Driver) (any, error)) (any, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, err := s.driver(ctx, e)
	if err != nil {
		return nil, err
	}
	out, err := fn(d)
	if err == nil || !sessionLost(err) {
		return out, err
	}
	// The switch forgot the session. Log in again and repeat the call: every
	// operation here is either a read or idempotent, so one retry is safe.
	e.driver = nil
	d, err = s.driver(ctx, e)
	if err != nil {
		return nil, err
	}
	return fn(d)
}

func (s *Server) driver(ctx context.Context, e *entry) (Driver, error) {
	if e.driver != nil {
		return e.driver, nil
	}
	d, err := e.connect(ctx)
	if err != nil {
		return nil, err
	}
	e.driver = d
	return d, nil
}

func sessionLost(err error) bool {
	var se *webui.StatusError
	return errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden)
}

// --- reads ---------------------------------------------------------------

func (s *Server) getInfo(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) { return d.Info(r.Context()) })
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getPorts(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		ports, err := d.Ports(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(ports), "ports": ports}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getNeighbors(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		rows, err := d.Neighbors(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(rows), "neighbors": rows}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getMACs(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		rows, err := d.MACs(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(rows), "entries": rows}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getARP(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		rows, err := d.ARP(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(rows), "entries": rows}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getCableTest(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		rows, err := d.CableTest(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(rows), "ports": rows}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getStats(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	port := r.URL.Query().Get("port")
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		stats, err := d.Stats(r.Context(), port)
		if err != nil {
			return nil, err
		}
		return map[string]any{"stats": stats}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getPoE(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		poe, err := d.PoE(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(poe.Ports), "poe": poe}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getVLANs(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		vlans, err := d.VLANs(r.Context())
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": len(vlans), "vlans": vlans}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getPVID(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	want, err := portFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		rows, err := d.PVIDs(r.Context())
		if err != nil {
			return nil, err
		}
		rows = filterPVIDs(rows, want)
		return map[string]any{"count": len(rows), "ports": rows}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getMembers(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	vlan, err := pathVLAN(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	want, err := portFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		rows, err := d.Members(r.Context(), vlan)
		if err != nil {
			return nil, err
		}
		rows = filterMembers(rows, want)
		return map[string]any{"vlan": vlan, "count": len(rows), "ports": rows}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// --- writes --------------------------------------------------------------

type pvidRequest struct {
	Ports     []string `json:"ports"`
	Native    int      `json:"native"`
	Admit     string   `json:"admit"`
	Filtering string   `json:"filtering"`
	Priority  *int     `json:"priority"`
}

func (s *Server) putPVID(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req pvidRequest
	if !decode(w, r, &req) {
		return
	}
	ports, err := prosafe.ParsePortList(req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Native == 0 && req.Admit == "" && req.Filtering == "" && req.Priority == nil {
		writeError(w, http.StatusBadRequest, "nothing to change: set native, admit, filtering or priority")
		return
	}
	change := prosafe.PVIDChange{
		Native: req.Native, Admit: req.Admit, Filtering: req.Filtering, Priority: req.Priority,
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.SetPVID(r.Context(), ports, change); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true, "ports": ports}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type poeRequest struct {
	Ports     []string `json:"ports"`
	Admin     string   `json:"admin"`
	Priority  string   `json:"priority"`
	Detection string   `json:"detection"`
	LimitType string   `json:"limit_type"`
	LimitMW   int      `json:"limit_mw"`
}

func (s *Server) putPoE(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req poeRequest
	if !decode(w, r, &req) {
		return
	}
	ports, err := prosafe.ParsePortList(req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Admin == "" && req.Priority == "" && req.Detection == "" && req.LimitType == "" && req.LimitMW == 0 {
		writeError(w, http.StatusBadRequest, "nothing to change: set admin, priority, detection, limit_type or limit_mw")
		return
	}
	change := prosafe.PoEChange{
		Admin: req.Admin, Priority: req.Priority, Detection: req.Detection,
		LimitType: req.LimitType, LimitmW: req.LimitMW,
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.SetPoE(r.Context(), ports, change); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true, "ports": ports}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type poeCycleRequest struct {
	Ports       []string `json:"ports"`
	WaitSeconds int      `json:"wait_seconds"`
	Force       bool     `json:"force"`
}

func (s *Server) postPoECycle(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req poeCycleRequest
	if !decode(w, r, &req) {
		return
	}
	ports, err := prosafe.ParsePortList(req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(ports) == 0 {
		writeError(w, http.StatusBadRequest, "no ports given")
		return
	}
	wait := time.Duration(req.WaitSeconds) * time.Second
	opt := prosafe.PoECycleOptions{Wait: wait, Force: req.Force}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		res, err := d.CyclePoE(r.Context(), ports, opt)
		if err != nil {
			return nil, err
		}
		return map[string]any{"cycled": true, "count": len(res), "ports": res}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type poeTrapsRequest struct {
	State string `json:"state"`
}

func (s *Server) putPoETraps(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req poeTrapsRequest
	if !decode(w, r, &req) {
		return
	}
	if req.State == "" {
		writeError(w, http.StatusBadRequest, "state is required: enable or disable")
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.SetPoETraps(r.Context(), req.State); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true, "state": strings.ToLower(req.State)}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type vlanRequest struct {
	VLAN int    `json:"vlan"`
	Name string `json:"name"`
}

func (s *Server) postVLAN(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req vlanRequest
	if !decode(w, r, &req) {
		return
	}
	if req.VLAN < 2 || req.VLAN > 4093 {
		writeError(w, http.StatusBadRequest, "vlan must be between 2 and 4093")
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.AddVLAN(r.Context(), req.VLAN, req.Name); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true, "vlan": req.VLAN, "name": req.Name}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deleteVLAN(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	id, err := strconv.Atoi(r.PathValue("vlan"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "vlan must be a number")
		return
	}
	if id == 1 {
		writeError(w, http.StatusBadRequest, "VLAN 1 carries the management address and cannot be deleted")
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.DeleteVLAN(r.Context(), id); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true, "vlan": id}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type portsRequest struct {
	Ports       []string `json:"ports"`
	Admin       string   `json:"admin"`
	Description *string  `json:"description"`
	Speed       string   `json:"speed"`
	Trap        string   `json:"trap"`
	FrameSize   int      `json:"frame_size"`
}

func (s *Server) putPorts(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req portsRequest
	if !decode(w, r, &req) {
		return
	}
	ports, err := prosafe.ParsePortList(req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Admin == "" && req.Description == nil && req.Speed == "" && req.Trap == "" && req.FrameSize == 0 {
		writeError(w, http.StatusBadRequest, "nothing to change: set admin, description, speed, trap or frame_size")
		return
	}
	change := prosafe.PortChange{
		Admin: req.Admin, Description: req.Description,
		Speed: req.Speed, Trap: req.Trap, FrameSize: req.FrameSize,
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.SetPorts(r.Context(), ports, change); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true, "ports": ports}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type infoRequest struct {
	Name     *string `json:"name"`
	Location *string `json:"location"`
	Contact  *string `json:"contact"`
}

func (s *Server) putInfo(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req infoRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Name == nil && req.Location == nil && req.Contact == nil {
		writeError(w, http.StatusBadRequest, "nothing to change: set name, location or contact")
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		change := prosafe.InfoChange{Name: req.Name, Location: req.Location, Contact: req.Contact}
		if err := d.SetInfo(r.Context(), change); err != nil {
			return nil, err
		}
		return map[string]any{"applied": true}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type rebootRequest struct {
	Wait        *bool `json:"wait"`
	WaitSeconds int   `json:"wait_seconds"`
}

func (s *Server) postReboot(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req rebootRequest
	if !decode(w, r, &req) {
		return
	}
	wait := req.Wait == nil || *req.Wait
	timeout := time.Duration(req.WaitSeconds) * time.Second
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.Reboot(r.Context()); err != nil {
			return nil, err
		}
		ready := false
		if wait {
			if err := d.WaitReady(r.Context(), timeout); err != nil {
				return nil, err
			}
			ready = true
		}
		return map[string]any{"sent": true, "ready": ready}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type memberRequest struct {
	Ports []string `json:"ports"`
	State string   `json:"state"`
}

func (s *Server) putMembers(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	vlan, err := pathVLAN(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req memberRequest
	if !decode(w, r, &req) {
		return
	}
	ports, err := prosafe.ParsePortList(req.Ports)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	changes := make([]prosafe.MemberChange, 0, len(ports))
	for _, p := range ports {
		changes = append(changes, prosafe.MemberChange{Port: p, State: prosafe.MemberState(req.State)})
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.SetMembers(r.Context(), vlan, changes); err != nil {
			return nil, err
		}
		return map[string]any{"vlan": vlan, "state": req.State, "applied": true, "ports": ports}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) postSave(w http.ResponseWriter, r *http.Request) {
	e, ok := s.lookup(w, r)
	if !ok {
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, `saving rewrites NVRAM: send {"confirm":true}`)
		return
	}
	out, err := s.run(r.Context(), e, func(d Driver) (any, error) {
		if err := d.Save(r.Context()); err != nil {
			return nil, err
		}
		return map[string]any{"saved": true}, nil
	})
	if err != nil {
		s.fail(w, e, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// --- helpers -------------------------------------------------------------

// fail maps driver errors onto status codes: a bad request stays a 400, a
// switch that could not be reached or did not confirm is a 502.
func (s *Server) fail(w http.ResponseWriter, e *entry, err error) {
	status := http.StatusBadGateway
	msg := err.Error()
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	case errors.Is(err, prosafe.ErrNoPorts):
		status = http.StatusBadRequest
	case strings.Contains(msg, "outside"), strings.Contains(msg, "not a port"),
		strings.Contains(msg, "does not exist"), strings.Contains(msg, "not a membership state"),
		strings.Contains(msg, "is not a"):
		status = http.StatusBadRequest
	}
	if s.logf != nil {
		s.logf("switch %s: %v", e.target.ID, err)
	}
	writeError(w, status, msg)
}

func pathVLAN(r *http.Request) (int, error) {
	v, err := strconv.Atoi(r.PathValue("vlan"))
	if err != nil || v < 1 || v > 4093 {
		return 0, fmt.Errorf("%q is not a VLAN id (1..4093)", r.PathValue("vlan"))
	}
	return v, nil
}

// portFilter reads repeatable ?port= values, each of which may itself be a
// range or a comma list.
func portFilter(r *http.Request) ([]string, error) {
	vals := r.URL.Query()["port"]
	if len(vals) == 0 {
		return nil, nil
	}
	return prosafe.ParsePortList(vals)
}

func filterPVIDs(rows []prosafe.PVID, want []string) []prosafe.PVID {
	if len(want) == 0 {
		return rows
	}
	keep := lowerSet(want)
	out := make([]prosafe.PVID, 0, len(rows))
	for _, p := range rows {
		if keep[strings.ToLower(p.Port)] {
			out = append(out, p)
		}
	}
	return out
}

func filterMembers(rows []prosafe.Member, want []string) []prosafe.Member {
	if len(want) == 0 {
		return rows
	}
	keep := lowerSet(want)
	out := make([]prosafe.Member, 0, len(rows))
	for _, m := range rows {
		if keep[strings.ToLower(m.Port)] {
			out = append(out, m)
		}
	}
	return out
}

func lowerSet(in []string) map[string]bool {
	out := make(map[string]bool, len(in))
	for _, s := range in {
		out[strings.ToLower(s)] = true
	}
	return out
}

// decode reads a JSON body, rejecting unknown fields and oversized bodies so a
// typo like {"nativ":10} fails loudly instead of silently doing nothing.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "a JSON body is required")
			return false
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
