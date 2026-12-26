package sip

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

const limitsHead = "OPTIONS sip:x@127.0.0.1 SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.4;branch=z9hG4bKf\r\nMax-Forwards: 70\r\n" +
	"From: <sip:a@x>;tag=1\r\nTo: <sip:x@x>\r\nCall-ID: f1\r\nCSeq: 1 OPTIONS\r\n"

// foldFlood is the datagram of the review: one header folded into
// thousands of continuation lines, up to size bytes.
func foldFlood(size int) []byte {
	var b strings.Builder
	b.WriteString(limitsHead + "Subject: a\r\n")
	for b.Len() < size-8 {
		b.WriteString(" a\r\n")
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

// TestFoldFloodIsRefusedCheaply: a header folded into thousands of lines
// used to be joined one line at a time, copying the whole field again for
// each: a 64 KB datagram cost 265 MB of allocation and 30 ms, a 1 MB
// WebSocket message 70 GB and 11 s, before the flood guard saw either.
// Such a message is now refused after MaxFolds continuation lines.
func TestFoldFloodIsRefusedCheaply(t *testing.T) {
	for _, size := range []int{65000, 1 << 20} {
		msg := foldFlood(size)
		if _, err := Parse(msg); !errors.Is(err, ErrLimit) {
			t.Fatalf("%d byte fold flood: err %v, want ErrLimit", len(msg), err)
		}
		if n := testing.AllocsPerRun(5, func() { _, _ = Parse(msg) }); n > 4 {
			t.Errorf("%d byte fold flood: %.0f allocations per parse, want a handful", len(msg), n)
		}
	}
}

// TestFoldingCostsOneCopy: a field folded as often as is allowed, into
// long lines, is joined with one copy, not one per line.
func TestFoldingCostsOneCopy(t *testing.T) {
	chunk := strings.Repeat("x", MaxLine/(MaxFolds+2))
	var folded, flat strings.Builder
	folded.WriteString(limitsHead + "Subject: " + chunk + "\r\n")
	flat.WriteString(limitsHead + "Subject: " + chunk)
	for i := 0; i < MaxFolds; i++ {
		folded.WriteString("\t " + chunk + " \r\n")
		flat.WriteString(" " + chunk)
	}
	folded.WriteString("Content-Length: 0\r\n\r\n")
	flat.WriteString("\r\nContent-Length: 0\r\n\r\n")
	fm, err := Parse([]byte(folded.String()))
	if err != nil {
		t.Fatal(err)
	}
	pm, err := Parse([]byte(flat.String()))
	if err != nil {
		t.Fatal(err)
	}
	if fm.Get(HdrSubject) != pm.Get(HdrSubject) || len(fm.Headers) != len(pm.Headers) {
		t.Fatalf("the folded field was joined as %d bytes, want %d", len(fm.Get(HdrSubject)), len(pm.Get(HdrSubject)))
	}
	fb, pb := []byte(folded.String()), []byte(flat.String())
	fa := testing.AllocsPerRun(20, func() { _, _ = Parse(fb) })
	pa := testing.AllocsPerRun(20, func() { _, _ = Parse(pb) })
	if fa > pa+1 {
		t.Fatalf("folding into %d lines cost %.0f allocations, the same field on one line %.0f", MaxFolds+1, fa, pa)
	}
}

// TestFoldingJoinsAsBefore: continuation lines (spaces or tabs, CRLF or
// bare LF line ends) are joined with single spaces, as RFC 3261 §7.3.1
// reads them.
func TestFoldingJoinsAsBefore(t *testing.T) {
	msg := "INVITE sip:vivekg@chair-dnrc.example.com;unknownparam SIP/2.0\r\n" +
		"TO :\r\n sip:vivekg@chair-dnrc.example.com ;   tag    = 1918181833n\r\n" +
		"from   : \"J Rosenberg \\\\\\\"\"       <sip:jdrosen@example.com>\r\n  ;\r\n  tag = 98asjd8\r\n" +
		"MaX-fOrWaRdS: 0068\r\nCall-ID: wsinv.ndaksdj@192.0.2.1\r\n" +
		"cseq: 0009\n  INVITE\n" +
		"Via  : SIP  /   2.0\r\n /UDP\r\n    192.0.2.2;branch=390skdjuw\r\n" +
		"NewFangledHeader:   newfangled value\r\n\t continued newfangled value \r\n" +
		"v:  SIP  / 2.0  / TCP     spindle.example.com   ;\r\n  branch  =   z9hG4bK9ikj8  ,\r\n SIP  /    2.0   / UDP  192.168.255.111   ; branch=\r\n z9hG4bK30239\r\n" +
		"Content-Length: 0\r\n\r\n"
	m, err := Parse([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		HdrTo:              "sip:vivekg@chair-dnrc.example.com ;   tag    = 1918181833n",
		HdrFrom:            `"J Rosenberg \\\""       <sip:jdrosen@example.com> ; tag = 98asjd8`,
		HdrCSeq:            "0009 INVITE",
		"NewFangledHeader": "newfangled value continued newfangled value",
	} {
		if got := m.Get(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if vias := m.Values(HdrVia); len(vias) != 3 || vias[0] != "SIP  /   2.0 /UDP 192.0.2.2;branch=390skdjuw" {
		t.Errorf("vias %q", vias)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if n, method, ok := m.CSeq(); !ok || n != 9 || method != MethodInvite || m.ToTag() != "1918181833n" {
		t.Fatalf("CSeq %d %s, To tag %q", n, method, m.ToTag())
	}
}

// TestHeaderLimits: the limits are exact, and a message at each of them
// is still read.
func TestHeaderLimits(t *testing.T) {
	// build writes a request with fields header fields (limitsHead has
	// six), then extra.
	build := func(fields int, extra string) []byte {
		var b strings.Builder
		b.WriteString(limitsHead)
		for i := 6; i < fields; i++ {
			b.WriteString("X-Pad-" + strconv.Itoa(i) + ": a\r\n")
		}
		b.WriteString(extra + "\r\n")
		return []byte(b.String())
	}
	long := func(n int) string { return "X-Long: " + strings.Repeat("y", n-len("X-Long: ")) + "\r\n" }
	folds := func(n int) string { return "X-Folded: a\r\n" + strings.Repeat(" b\r\n", n) }
	for _, c := range []struct {
		name string
		msg  []byte
		ok   bool
	}{
		{"MaxHeaders fields", build(MaxHeaders, ""), true},
		{"one field more", build(MaxHeaders+1, ""), false},
		{"a field of MaxLine bytes", build(6, long(MaxLine)), true},
		{"a field one byte longer", build(6, long(MaxLine+1)), false},
		{"MaxFolds continuation lines", build(6, folds(MaxFolds)), true},
		{"one continuation line more", build(6, folds(MaxFolds+1)), false},
		{"folded lines longer than MaxLine together", build(6, "X-Folded: a\r\n "+strings.Repeat("z", MaxLine/2)+"\r\n "+strings.Repeat("z", MaxLine/2)+"\r\n"), false},
		{"a Request-URI longer than MaxLine", []byte("OPTIONS sip:" + strings.Repeat("u", MaxLine) + "@x SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n\r\n"), false},
	} {
		m, err := Parse(c.msg)
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.ok && m.Validate() != nil:
			t.Errorf("%s: %v", c.name, m.Validate())
		case !c.ok && !errors.Is(err, ErrLimit):
			t.Errorf("%s: err %v, want ErrLimit", c.name, err)
		}
	}
	if m, _ := Parse(build(6, folds(MaxFolds))); m.Get("X-Folded") != "a"+strings.Repeat(" b", MaxFolds) {
		t.Fatalf("folded field %q", m.Get("X-Folded"))
	}
}

// TestBareCarriageReturnRefused: a carriage return inside a header line
// is refused. Kept, it reached the next hop, and one that ends lines at a
// carriage return read a header field this node never saw, such as a
// P-Asserted-Identity after the P-CSCF had removed the handset's own.
func TestBareCarriageReturnRefused(t *testing.T) {
	for _, s := range []string{
		limitsHead + "Subject: hi\rP-Asserted-Identity: <sip:victim@x>\r\nContent-Length: 0\r\n\r\n",
		limitsHead + "Authorization: Digest username=\"u@r\", realm=\"r\"\r, integrity-protected=\"yes\"\r\n\r\n",
		limitsHead + "Subject: a\r\n b\rc\r\n\r\n",
		"OPTIONS sip:x@y\r SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\n\r\n",
	} {
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrHeader) {
			t.Errorf("%q: err %v, want ErrHeader", s, err)
		}
	}
	// Lines may end in CRLF, a bare LF or (a broken sender's) CRCRLF, and a
	// body may hold anything.
	ok := strings.ReplaceAll(limitsHead, "\r\n", "\n") + "Content-Type: text/plain\nContent-Length: 4\n\na\rb\r"
	if m, err := Parse([]byte(ok)); err != nil || string(m.Body) != "a\rb\r" || m.Validate() != nil {
		t.Fatalf("LF line ends: %v", err)
	}
	crcr := strings.ReplaceAll(limitsHead+"Subject: a\r\n b \r\n\r\n", "\r\n", "\r\r\n")
	if m, err := Parse([]byte(crcr)); err != nil || m.Get("Subject") != "a b" || m.CallID() != "f1" {
		t.Fatalf("CRCRLF line ends: %v", err)
	}
}

// TestAuthParamsCannotHideFromSet: the P-CSCF replaces the
// integrity-protected a handset wrote with Set, and the S-CSCF reads the
// first with Get. A carriage return before the comma used to leave the
// handset's parameter under a key Set did not match (", integrity-
// protected"), which String then wrote out as integrity-protected, ahead
// of the one the P-CSCF added: the S-CSCF believed the handset.
func TestAuthParamsCannotHideFromSet(t *testing.T) {
	for _, v := range []string{
		"Digest username=\"u@r\", realm=\"r\"\r, integrity-protected=\"yes\", nonce=\"\", response=\"\"",
		"Digest username=\"u@r\", realm=\"r\"\n, integrity-protected=\"yes\"",
		"Digest username=\"u@r\", realm=\"r\" \r, integrity-protected=\"yes\"",
		"Digest username=\"u@r\",\r integrity-protected=\"yes\"",
	} {
		a, err := ParseAuth(v)
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		a.Set("integrity-protected", "no", true)
		b, err := ParseAuth(a.String())
		if err != nil || b.Get("integrity-protected") != "no" || b.Get("username") != "u@r" {
			t.Errorf("%q: the next hop reads integrity-protected=%q (%v)", v, b.Get("integrity-protected"), err)
		}
	}
}
