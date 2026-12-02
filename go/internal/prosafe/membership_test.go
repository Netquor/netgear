package prosafe

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

// TestParseMembersRealPage pins the reader against a capture of a real
// GS108Tv2 membership page (sanitized: no address, MAC or serial).
func TestParseMembersRealPage(t *testing.T) {
	members, err := parseMembers(fixture(t, "vlan_ports.html"))
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 12 {
		t.Fatalf("%d members, want 8 ports + 4 LAGs: %+v", len(members), members)
	}
	want := []string{"g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8", "lag1", "lag2", "lag3", "lag4"}
	for i, name := range want {
		if members[i].Port != name {
			t.Fatalf("member %d is %s, want %s", i, members[i].Port, name)
		}
		if members[i].State != MemberUntagged {
			t.Fatalf("%s is %s, want untagged", name, members[i].State)
		}
	}
}

func TestMembersSelectsVLAN(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	members, err := d.Members(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 12 || members[0].State != MemberBlocked {
		t.Fatalf("VLAN 2 = %+v", members)
	}
	last := s.posts[len(s.posts)-1]
	if got := last.Get("vlanid"); got != "2" {
		t.Fatalf("posted vlanid = %q", got)
	}
	// The dropdown handler clears the derived lists; a stale list would make
	// the device render the previous VLAN's members.
	if last.Get("hiddenTagged") != "" || last.Get("hiddenUnTagged") != "" {
		t.Fatalf("derived lists not cleared: %v", last)
	}
	if last.Get("submt") == ApplyValue {
		t.Fatal("reading a VLAN posted the Apply flag")
	}
}

func TestMembersRejectsUnknownVLAN(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	if _, err := d.Members(context.Background(), 4093); err == nil {
		t.Fatal("nonexistent VLAN accepted")
	} else if !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("err = %v", err)
	}
}

func TestSetMembersAppliesAndVerifies(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	err := d.SetMembers(context.Background(), 1, []MemberChange{
		{Port: "g1", State: MemberBlocked},
		{Port: "lag2", State: MemberTagged},
	})
	if err != nil {
		t.Fatal(err)
	}
	var write url.Values
	for _, p := range s.posts {
		if p.Get("submt") == ApplyValue {
			write = p
		}
	}
	if write == nil {
		t.Fatal("no post carried the Apply flag")
	}
	last := write
	if last.Get("vlanid") != "1" {
		t.Fatalf("vlanid = %q", last.Get("vlanid"))
	}
	// Same order as the grid, one digit per column.
	want := "3,2,2,2,2,2,2,2,2,1,2,2"
	if got := last.Get("hiddenMem"); got != want {
		t.Fatalf("hiddenMem = %q, want %q", got, want)
	}
}

func TestSetMembersDetectsSilentNoOp(t *testing.T) {
	s := newSwitchServer(t)
	s.ignore = true
	d, done := s.client(t)
	defer done()

	err := d.SetMembers(context.Background(), 1, []MemberChange{{Port: "g3", State: MemberTagged}})
	if err == nil {
		t.Fatal("silent no-op reported as success")
	}
	if !strings.Contains(err.Error(), "g3 is untagged, want tagged") {
		t.Fatalf("err = %v", err)
	}
}

func TestSetMembersRejectsUnknownPort(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	err := d.SetMembers(context.Background(), 1, []MemberChange{{Port: "g99", State: MemberTagged}})
	if err == nil || !strings.Contains(err.Error(), "g99 is not a port") {
		t.Fatalf("err = %v", err)
	}
}

func TestSetMembersRejectsBadState(t *testing.T) {
	s := newSwitchServer(t)
	d, done := s.client(t)
	defer done()

	err := d.SetMembers(context.Background(), 1, []MemberChange{{Port: "g1", State: "native"}})
	if err == nil || !strings.Contains(err.Error(), "not a membership state") {
		t.Fatalf("err = %v", err)
	}
}
