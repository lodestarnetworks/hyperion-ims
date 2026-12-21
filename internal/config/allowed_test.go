package config

import "testing"

func TestSubscriberAllowed(t *testing.T) {
	c := &Config{}
	if !c.SubscriberAllowed("001010000000001@ims.example") {
		t.Fatal("an empty list must allow everyone")
	}
	c.IMS.AllowedSubscribers = []string{"001010*214", "sip:+447700900001@*"}
	for id, want := range map[string]bool{
		"001010000000214@ims.mnc001.mcc001.3gppnetwork.org":     true,  // IMSI of an IMS AKA private identity
		"sip:001010000000214@ims.mnc001.mcc001.3gppnetwork.org": true,  // public identity built from the IMSI
		"001010000000215@ims.mnc001.mcc001.3gppnetwork.org":     false, // a neighbour
		"001010000000214": true,
		"214":             false,
		"sip:+447700900001@ims.example;user=phone": true,
		"tel:+447700900001":                        false,
		"":                                         false,
	} {
		if got := c.SubscriberAllowed(id); got != want {
			t.Errorf("SubscriberAllowed(%q) = %v, want %v", id, got, want)
		}
	}
	if !c.SubscriberAllowed("nobody@ims.example", "sip:001010000000214@ims.example") {
		t.Error("one allowed identity of several must be enough")
	}
	for p, want := range map[string]string{"a*c": "abbbc", "a?c": "abc", "*": "", "**x": "x", "a*b*c": "aXbYc"} {
		if !glob(p, want) {
			t.Errorf("glob(%q, %q) = false", p, want)
		}
	}
	for p, s := range map[string]string{"a?c": "ac", "a*c": "ab", "abc": "abcd"} {
		if glob(p, s) {
			t.Errorf("glob(%q, %q) = true", p, s)
		}
	}
}

func TestParseRefusesUnknownKeys(t *testing.T) {
	if _, err := Parse([]byte("ims:\n  domain: ims.example\n  alowed_subscribers: [\"x\"]\n")); err == nil {
		t.Fatal("a misspelt key must be refused")
	}
	c, err := Parse([]byte("ims:\n  domain: ims.example\n  allowed_subscribers: [\"x\"]\n"))
	if err != nil || len(c.IMS.AllowedSubscribers) != 1 {
		t.Fatalf("a valid document: %v %+v", err, c)
	}
	if _, err := Parse(nil); err != nil {
		t.Fatalf("an empty document gives the defaults: %v", err)
	}
}

func TestParseDropsRetiredKeys(t *testing.T) {
	c, err := Parse([]byte("ims:\n  domain: ims.example\npcscf:\n  trusted_peers: [10.0.0.1]\n  rx:\n    failure_policy: continue\nicscf:\n  unknown_user: 404\n"))
	if err != nil || c.IMS.Domain != "ims.example" {
		t.Fatalf("settings of earlier versions must not stop a node from starting: %v", err)
	}
}
