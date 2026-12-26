package tas

import (
	"strings"
	"testing"
)

// TestOperatorBarring (TAS-08): barring the operator imposes applies with
// the subscriber's own, and neither Ut nor service codes lift it; service
// codes need a barring password; the console, saving services without the
// operator's barring, keeps it.
func TestOperatorBarring(t *testing.T) {
	server := testUtDocument(t)
	const key = "test"
	svc := Defaults(server.Cfg())
	svc.Barring.Operator = &OperatorBarring{International: true, AllIncoming: true, Prefixes: []string{"4487"}}
	if err := server.SaveServices(key, svc); err != nil {
		t.Fatal(err)
	}
	barred := func(what, ruri string) {
		t.Helper()
		s, _ := server.Services(key)
		if why := server.outgoingBarred(s.Barring, ruri, Dialled(ruri)); why == "" {
			t.Fatalf("%s: a call to %s is not barred", what, ruri)
		}
		if !s.Barring.Effective().AllIncoming {
			t.Fatalf("%s: incoming calls not barred", what)
		}
	}
	barred("operator barring", "tel:+33123456789")
	barred("operator prefix", "tel:+448712345678")

	// Ut: the subscriber's outgoing barring document, every rule off.
	ocb := `<outgoing-communication-barring active="true"><cp:ruleset>` +
		`<cp:rule id="BAOC"><cp:conditions><rule-deactivated/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>` +
		`<cp:rule id="BOIC"><cp:conditions><international/><rule-deactivated/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>` +
		`</cp:ruleset></outgoing-communication-barring>`
	if got := requestUtDocument(server, "PUT", "outgoing-communication-barring", ocb, nil); got.Code != 200 {
		t.Fatalf("OCB PUT: %d %s", got.Code, got.Body)
	}
	icb := `<incoming-communication-barring active="true"><cp:ruleset>` +
		`<cp:rule id="BAIC"><cp:conditions><rule-deactivated/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>` +
		`</cp:ruleset></incoming-communication-barring>`
	if got := requestUtDocument(server, "PUT", "incoming-communication-barring", icb, nil); got.Code != 200 {
		t.Fatalf("ICB PUT: %d %s", got.Code, got.Body)
	}
	barred("after Ut", "tel:+33123456789")

	// An incoming barring rule cannot change outgoing barring, and an
	// active rule the server cannot carry out is refused.
	icbIntl := `<incoming-communication-barring active="true"><cp:ruleset>` +
		`<cp:rule id="BIC-x"><cp:conditions><international/></cp:conditions><cp:actions><allow>false</allow></cp:actions></cp:rule>` +
		`</cp:ruleset></incoming-communication-barring>`
	if got := requestUtDocument(server, "PUT", "incoming-communication-barring", icbIntl, nil); got.Code != 409 {
		t.Fatalf("ICB rule on an outgoing condition: %d, want 409", got.Code)
	}
	if s, _ := server.Services(key); s.Barring.International {
		t.Fatal("an incoming barring rule set outgoing international barring")
	}

	// Service codes change nothing while there is no barring password.
	s := served{key: key}
	for _, code := range []string{"#331#", "*33#", "#35*1234#"} {
		if text, ok := server.mmi(s, code); !ok || !strings.Contains(text, "until a barring password is set") {
			t.Fatalf("%s without a barring password: %q", code, text)
		}
	}
	if cur, _ := server.Services(key); cur.Barring.AllOutgoing {
		t.Fatal("outgoing barring changed without a barring password")
	}

	// With the operator's barring password: lifting the operator's part is
	// refused, and a query reports what applies.
	cur, _ := server.Services(key)
	op := *cur.Barring.Operator
	op.Password = "4321"
	cur.Barring.Operator = &op
	if err := server.SaveServices(key, cur); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ code, want string }{
		{"#331*1111#", "The barring password is not correct."},
		{"#331*4321#", "International calls are barred. The setting could not be changed."},
		{"*#331#", "International calls are barred."},
		{"#35*4321#", "Incoming calls are barred. The setting could not be changed."},
		{"*33*4321#", "Outgoing calls are now barred."},
		{"#33*4321#", "Outgoing calls are no longer barred."},
		{"*#33#", "Outgoing calls are not barred."},
	} {
		if text, ok := server.mmi(s, tc.code); !ok || text != tc.want {
			t.Fatalf("%s: %q, want %q", tc.code, text, tc.want)
		}
	}
	barred("after service codes", "tel:+33123456789")
	v := ukVoice(t)
	for _, text := range []string{"International calls are barred. The setting could not be changed.",
		"Incoming calls are barred. The setting could not be changed."} {
		if _, ok := v.speakBuiltin(text); !ok {
			t.Errorf("the built-in voice cannot say %q", text)
		}
	}

	// The console saves without the operator's barring: it stays. An empty
	// one lifts it.
	cur, _ = server.Services(key)
	cur.Barring.Operator = nil
	cur.CallWaiting = !cur.CallWaiting
	if err := server.SaveServices(key, cur); err != nil {
		t.Fatal(err)
	}
	barred("after a console save", "tel:+33123456789")
	if s, _ := server.Services(key); s.Barring.Operator == nil || s.Barring.Operator.Password != "4321" {
		t.Fatalf("a console save changed the operator's barring: %+v", s.Barring.Operator)
	}
	cur.Barring.Operator = &OperatorBarring{}
	if err := server.SaveServices(key, cur); err != nil {
		t.Fatal(err)
	}
	if s, _ := server.Services(key); s.Barring.Operator != nil || server.outgoingBarred(s.Barring, "tel:+33123456789", "+33123456789") != "" {
		t.Fatalf("operator barring not lifted: %+v", s.Barring)
	}
}
