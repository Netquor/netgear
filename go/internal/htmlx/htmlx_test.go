package htmlx

import "testing"

const page = `<HTML><HEAD><SCRIPT>
function x(){ document.write("<input name='fake' value='1'>"); }
</SCRIPT></HEAD><BODY>
<FORM method="post" ACTION="/switching/dot1q/qnp_port_cfg_rw.html">
<INPUT type="hidden" name="unit_no" value="1">
<INPUT type="text" name="pvid" value="10">
<INPUT type="checkbox" name="CBox_1" value="on">
<INPUT type="checkbox" name="CBox_2" value="on" checked>
<INPUT type="text" name="ignored" value="x" disabled>
<SELECT name="ftype"><OPTION value="Blank"><OPTION value="all">Admit All<OPTION value="vlan" selected>VLAN Only</SELECT>
<INPUT type="hidden" name="submt" value="0">
</FORM>
<TABLE>
<TR class="font10"><TD>g1</TD><TD>Enable</TD><TD><INPUT type="checkbox" name="CBox_1"></TD></TR>
<TR class="font10"><TD>g2</TD><TD>Disable</TD><TD><SELECT name="speed"><OPTION value="Auto">Auto</OPTION></SELECT></TD></TR>
</TABLE>
</BODY></HTML>`

func TestForms(t *testing.T) {
	forms := Forms(page)
	if len(forms) != 1 {
		t.Fatalf("got %d forms", len(forms))
	}
	f := forms[0]
	if f.Action != "/switching/dot1q/qnp_port_cfg_rw.html" || f.Method != "POST" {
		t.Fatalf("form = %s %s", f.Method, f.Action)
	}
	if got := f.Named1("pvid").Value; got != "10" {
		t.Errorf("pvid = %q", got)
	}
	if got := f.Named1("ftype").SelectedValue(); got != "vlan" {
		t.Errorf("ftype = %q", got)
	}
	if f.Named1("fake") != nil {
		t.Error("script body was parsed as markup")
	}
	v := f.Values()
	if v.Get("ignored") != "" {
		t.Error("disabled field submitted")
	}
	if got := v["CBox_2"]; len(got) != 1 || got[0] != "on" {
		t.Errorf("checked box = %v", got)
	}
	if _, ok := v["CBox_1"]; ok {
		t.Error("unchecked box submitted")
	}
	if got := v.Get("submt"); got != "0" {
		t.Errorf("submt = %q", got)
	}
}

func TestRows(t *testing.T) {
	rows := Rows(page)
	var found int
	for _, r := range rows {
		if len(r.Cells) < 3 {
			continue
		}
		if r.Cells[0].Text == "g1" {
			found++
			if r.Cells[1].Text != "Enable" {
				t.Errorf("g1 cell 1 = %q", r.Cells[1].Text)
			}
			if r.Cells[2].Named("CBox_1") == nil {
				t.Error("g1 checkbox not attached to its cell")
			}
		}
		if r.Cells[0].Text == "g2" {
			found++
			sel := r.Cells[2].Named("speed")
			if sel == nil || sel.SelectedValue() != "Auto" {
				t.Errorf("g2 select = %+v", sel)
			}
		}
	}
	if found != 2 {
		t.Fatalf("found %d target rows", found)
	}
}

func TestClean(t *testing.T) {
	if got := Clean("  a \n\t b  "); got != "a b" {
		t.Errorf("Clean = %q", got)
	}
}
