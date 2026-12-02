// Package htmlx is a small, tolerant HTML reader for the NETGEAR web UI.
//
// These pages are hand-written 1990s HTML: unclosed <option> and <td>, nested
// layout tables, and JavaScript string literals that contain markup. A real
// HTML5 parser is more than this needs, so the scanner skips comments and
// script bodies and the builders below only care about forms, inputs and table
// rows.
package htmlx

import (
	"html"
	"net/url"
	"strings"
)

type Kind int

const (
	Text Kind = iota
	StartTag
	EndTag
)

type Attr struct {
	Name string
	Val  string
}

type Token struct {
	Kind  Kind
	Name  string
	Attrs []Attr
	Text  string
	Self  bool
}

// Attr returns the first attribute with this name.
func (t Token) Attr(name string) (string, bool) {
	for _, a := range t.Attrs {
		if a.Name == name {
			return a.Val, true
		}
	}
	return "", false
}

func (t Token) Has(name string) bool {
	_, ok := t.Attr(name)
	return ok
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'
}

func isNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '-' || c == '_' || c == ':' || c == '.'
}

// Tokens scans src. Script and style bodies and comments are dropped; the
// remainder is emitted as start tags, end tags and text.
func Tokens(src string) []Token {
	var out []Token
	i := 0
	for i < len(src) {
		lt := strings.IndexByte(src[i:], '<')
		if lt < 0 {
			if s := src[i:]; s != "" {
				out = append(out, Token{Kind: Text, Text: html.UnescapeString(s)})
			}
			break
		}
		if lt > 0 {
			out = append(out, Token{Kind: Text,
				Text: html.UnescapeString(src[i : i+lt])})
		}
		i += lt
		rest := src[i:]
		switch {
		case strings.HasPrefix(rest, "<!--"):
			end := strings.Index(rest[4:], "-->")
			if end < 0 {
				return out
			}
			i += 4 + end + 3
			continue
		case strings.HasPrefix(rest, "<!") || strings.HasPrefix(rest, "<?"):
			end := strings.IndexByte(rest, '>')
			if end < 0 {
				return out
			}
			i += end + 1
			continue
		}

		j := i + 1
		closing := false
		if j < len(src) && src[j] == '/' {
			closing = true
			j++
		}
		for j < len(src) && isSpace(src[j]) {
			j++
		}
		k := j
		for k < len(src) && isNameChar(src[k]) {
			k++
		}
		if k == j { // a stray '<'
			i++
			continue
		}
		tok := Token{Kind: StartTag, Name: strings.ToLower(src[j:k])}
		if closing {
			tok.Kind = EndTag
		}
		p := k
		for p < len(src) {
			for p < len(src) && isSpace(src[p]) {
				p++
			}
			if p >= len(src) {
				break
			}
			if src[p] == '>' {
				p++
				break
			}
			if src[p] == '/' {
				if p+1 < len(src) && src[p+1] == '>' {
					tok.Self = true
					p += 2
					break
				}
				p++
				continue
			}
			a := p
			for p < len(src) && !isSpace(src[p]) && src[p] != '=' &&
				src[p] != '>' && src[p] != '/' {
				p++
			}
			name := strings.ToLower(src[a:p])
			var val string
			for p < len(src) && isSpace(src[p]) {
				p++
			}
			if p < len(src) && src[p] == '=' {
				p++
				for p < len(src) && isSpace(src[p]) {
					p++
				}
				if p < len(src) && (src[p] == '"' || src[p] == '\'') {
					q := src[p]
					p++
					v := p
					for p < len(src) && src[p] != q {
						p++
					}
					val = src[v:p]
					if p < len(src) {
						p++
					}
				} else {
					v := p
					for p < len(src) && !isSpace(src[p]) && src[p] != '>' {
						p++
					}
					val = src[v:p]
				}
			}
			if name != "" {
				tok.Attrs = append(tok.Attrs, Attr{name, html.UnescapeString(val)})
			}
		}
		out = append(out, tok)
		i = p
		if tok.Kind == StartTag && !tok.Self &&
			(tok.Name == "script" || tok.Name == "style") {
			lower := strings.ToLower(src[i:])
			end := strings.Index(lower, "</"+tok.Name)
			if end < 0 {
				break
			}
			gt := strings.IndexByte(src[i+end:], '>')
			if gt < 0 {
				break
			}
			i += end + gt + 1
		}
	}
	return out
}

type Option struct {
	Value    string
	Text     string
	Selected bool
}

type Field struct {
	Tag      string // input, select, textarea
	Type     string // input type, "select", "textarea"
	Name     string
	Value    string
	Checked  bool
	Disabled bool
	ReadOnly bool
	Options  []Option
}

// SelectedValue is the value the browser would submit for a select.
func (f *Field) SelectedValue() string {
	for _, o := range f.Options {
		if o.Selected {
			return o.Value
		}
	}
	if len(f.Options) > 0 {
		return f.Options[0].Value
	}
	return ""
}

// SelectedText returns the label of the selected option, falling back to its
// value. Pages that show "No Limit" but submit "1" need the label.
func (f *Field) SelectedText() string {
	for _, o := range f.Options {
		if o.Selected {
			if o.Text != "" {
				return o.Text
			}
			return o.Value
		}
	}
	if len(f.Options) > 0 {
		if f.Options[0].Text != "" {
			return f.Options[0].Text
		}
		return f.Options[0].Value
	}
	return ""
}

type Form struct {
	Action string
	Method string
	Fields []*Field
}

func (f *Form) Named(name string) []*Field {
	var out []*Field
	for _, x := range f.Fields {
		if x.Name == name {
			out = append(out, x)
		}
	}
	return out
}

func (f *Form) Named1(name string) *Field {
	if xs := f.Named(name); len(xs) > 0 {
		return xs[0]
	}
	return nil
}

func (f *Form) Has(name string) bool { return f.Named1(name) != nil }

// Values builds the body a browser would submit: disabled controls and
// buttons are skipped, unchecked boxes are omitted, selects contribute their
// selected option.
func (f *Form) Values() url.Values {
	v := url.Values{}
	for _, x := range f.Fields {
		if x.Name == "" || x.Disabled {
			continue
		}
		switch x.Tag {
		case "input":
			switch strings.ToLower(x.Type) {
			case "submit", "image", "button", "reset":
				continue
			case "checkbox", "radio":
				if x.Checked {
					val := x.Value
					if val == "" {
						val = "on"
					}
					v.Add(x.Name, val)
				}
			default:
				v.Add(x.Name, x.Value)
			}
		case "select":
			v.Add(x.Name, x.SelectedValue())
		case "textarea":
			v.Add(x.Name, x.Value)
		}
	}
	return v
}

// Forms returns the forms in document order.
func Forms(src string) []*Form {
	var out []*Form
	var cur *Form
	var sel *Field
	opt := -1
	var area *Field

	addField := func(t Token) *Field {
		if cur == nil {
			return nil
		}
		f := &Field{Tag: t.Name, Name: attr(t, "name"),
			Value: attr(t, "value")}
		switch t.Name {
		case "input":
			f.Type = strings.ToLower(attrOr(t, "type", "text"))
			f.Checked = t.Has("checked")
			f.Disabled = t.Has("disabled")
			f.ReadOnly = t.Has("readonly")
		case "select":
			f.Type = "select"
			f.Disabled = t.Has("disabled")
		case "textarea":
			f.Type = "textarea"
			f.Disabled = t.Has("disabled")
			f.ReadOnly = t.Has("readonly")
		}
		if f.Name != "" {
			cur.Fields = append(cur.Fields, f)
		}
		return f
	}

	for _, t := range Tokens(src) {
		switch t.Kind {
		case Text:
			if area != nil {
				area.Value += t.Text
			} else if sel != nil && opt >= 0 {
				sel.Options[opt].Text += t.Text
			}
		case StartTag:
			switch t.Name {
			case "form":
				cur = &Form{Action: attr(t, "action"),
					Method: strings.ToUpper(attrOr(t, "method", "GET"))}
			case "input":
				addField(t)
			case "select":
				sel = addField(t)
				opt = -1
			case "option":
				if sel != nil {
					sel.Options = append(sel.Options, Option{
						Value:    attr(t, "value"),
						Selected: t.Has("selected"),
					})
					opt = len(sel.Options) - 1
				}
			case "textarea":
				area = addField(t)
			}
		case EndTag:
			switch t.Name {
			case "form":
				if cur != nil {
					out = append(out, cur)
				}
				cur, sel, area, opt = nil, nil, nil, -1
			case "select":
				if sel != nil {
					for i := range sel.Options {
						sel.Options[i].Text = Clean(sel.Options[i].Text)
						if sel.Options[i].Value == "" {
							sel.Options[i].Value = sel.Options[i].Text
						}
					}
				}
				sel, opt = nil, -1
			case "textarea":
				if area != nil {
					area.Value = Clean(area.Value)
				}
				area = nil
			}
		}
	}
	// Tolerate a form without its closing tag.
	if cur != nil {
		out = append(out, cur)
	}
	return out
}

type Cell struct {
	Text   string
	Fields []*Field
}

func (c *Cell) Named(name string) *Field {
	for _, f := range c.Fields {
		if f.Name == name {
			return f
		}
	}
	return nil
}

type Row struct {
	Cells []Cell
}

// Rows returns every table row in document order, flattened across nested
// layout tables. Callers match on shape, for example "cell 1 is g3".
func Rows(src string) []Row {
	var out []Row
	var row *Row
	var cell *Cell
	var sel *Field
	opt := -1

	flushCell := func() {
		if cell != nil && row != nil {
			cell.Text = Clean(cell.Text)
			row.Cells = append(row.Cells, *cell)
		}
		cell = nil
		sel, opt = nil, -1
	}
	flushRow := func() {
		flushCell()
		if row != nil && len(row.Cells) > 0 {
			out = append(out, *row)
		}
		row = nil
	}

	for _, t := range Tokens(src) {
		switch t.Kind {
		case Text:
			if cell != nil {
				if sel != nil && opt >= 0 {
					sel.Options[opt].Text += t.Text
				} else {
					cell.Text += t.Text
				}
			}
		case StartTag:
			switch t.Name {
			case "tr":
				flushRow()
				row = &Row{}
			case "td", "th":
				flushCell()
				if row != nil {
					cell = &Cell{}
				}
			case "input", "select", "textarea":
				if cell == nil || row == nil {
					continue
				}
				f := &Field{Tag: t.Name, Name: attr(t, "name"),
					Value: attr(t, "value")}
				if t.Name == "input" {
					f.Type = strings.ToLower(attrOr(t, "type", "text"))
					f.Checked = t.Has("checked")
					f.Disabled = t.Has("disabled")
				} else {
					f.Type = t.Name
				}
				if f.Name != "" {
					cell.Fields = append(cell.Fields, f)
				}
				if t.Name == "select" {
					sel, opt = f, -1
				}
				if t.Name == "textarea" {
					cell.Text = ""
				}
			case "option":
				if sel != nil {
					sel.Options = append(sel.Options, Option{
						Value:    attr(t, "value"),
						Selected: t.Has("selected"),
					})
					opt = len(sel.Options) - 1
				}
			}
		case EndTag:
			switch t.Name {
			case "tr":
				flushRow()
			case "td", "th":
				flushCell()
			case "select":
				sel, opt = nil, -1
			}
		}
	}
	flushRow()
	return out
}

func attr(t Token, name string) string {
	v, _ := t.Attr(name)
	return v
}

func attrOr(t Token, name, def string) string {
	if v, ok := t.Attr(name); ok && v != "" {
		return v
	}
	return def
}

// Clean resolves character references, collapses whitespace and trims, which
// is what the UI's own text looks like once rendered. Entity decoding matters:
// the pages spell empty cells as &nbsp;, and a caller comparing labels should
// see empty text, not markup.
func Clean(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(s)), " ")
}
