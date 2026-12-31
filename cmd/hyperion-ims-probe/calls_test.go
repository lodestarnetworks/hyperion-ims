package main

import (
	"testing"
	"time"
)

// A lab on hosts of its own has private or documentation addresses. Anything
// else is refused, also with the flag.
func TestLabTarget(t *testing.T) {
	for addr, ok := range map[string]bool{
		"10.1.2.3:5060": true, "192.0.2.10:5060": true, "172.20.0.1:5060": true, "[2001:db8::1]:5060": true, "[fd00::1]:5060": true, "127.0.0.1:5060": true,
		"8.8.8.8:5060": false, "[2a00::1]:5060": false, "10.1.2.3:0": false, "10.1.2.3": false, "ims.example:5060": false, "": false,
	} {
		if _, err := labTarget(addr, true); (err == nil) != ok {
			t.Errorf("%q: %v", addr, err)
		}
	}
	if _, err := labTarget("10.1.2.3:5060", false); err == nil {
		t.Error("an address outside this host was taken without the flag")
	}
}

func TestDialled(t *testing.T) {
	const own = "sip:999700000000001@ims.example"
	for _, tc := range []struct {
		name string
		uris []string
		want string
	}{
		{"a telephone number", []string{"<" + own + ">", "<sip:+447700900001@ims.example>", "<tel:+447700900001>"}, "tel:+447700900001"},
		{"another identity", []string{"<" + own + ">", "<sip:alice@ims.example>"}, "sip:alice@ims.example"},
		{"only the one it registers with", []string{"<" + own + ">"}, ""},
		{"nothing", nil, ""},
	} {
		if got, err := dialled(tc.uris, own); got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
	}
}

func TestCallsPlan(t *testing.T) {
	good := callsPlan{calls: 1000, first: 1, perSocket: 1, rate: 50, hold: 24 * time.Hour, refresh: 30 * time.Minute, packet: 20 * time.Millisecond}
	if err := good.validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*callsPlan){
		"no calls":           func(p *callsPlan) { p.calls = 0 },
		"too many calls":     func(p *callsPlan) { p.calls = 5001 },
		"no identity":        func(p *callsPlan) { p.first = 0 },
		"no phones a socket": func(p *callsPlan) { p.perSocket = 0 },
		"no rate":            func(p *callsPlan) { p.rate = 0 },
		"too fast":           func(p *callsPlan) { p.rate = 500 },
		"no time":            func(p *callsPlan) { p.hold = 0 },
		"renewed all along":  func(p *callsPlan) { p.refresh = time.Second },
		"no audio":           func(p *callsPlan) { p.packet = 0 },
		"long packets":       func(p *callsPlan) { p.packet = 200 * time.Millisecond },
	} {
		p := good
		if change(&p); p.validate() == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
