package app

import (
	"log/slog"
	"maps"
	"reflect"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/transport"
)

// changed gives a setting another value.
func changed(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("127.0.0.9") // an address, where one is wanted
	case reflect.Int, reflect.Int64:
		v.SetInt(v.Int() + 2)
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Struct:
		for i := range v.NumField() {
			changed(v.Field(i))
		}
	case reflect.Slice:
		v.Set(reflect.Append(v, reflect.Zero(v.Type().Elem())))
		changed(v.Index(v.Len() - 1))
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		p.Elem().Set(v.Elem())
		changed(p.Elem())
		v.Set(p)
	}
}

// TestSettingsThatKeepTheRelay: another relay would know nothing of the calls
// that are up. Settings that are saved keep the one there is, except those that it
// is made with. Every setting is tried, so that a new one is not forgotten.
func TestSettingsThatKeepTheRelay(t *testing.T) {
	cfg := config.Default()
	cfg.Media.Builtin.Address, cfg.Media.RTPEngine.Address = "127.0.0.1", "127.0.0.1:2223"
	log := slog.New(slog.DiscardHandler)
	a := &App{Log: log, Env: core.NewEnv(cfg, log, nil, nil, nil)}
	a.reconcileMedia(cfg)
	madeWith := map[string]bool{"Address": true, "Advertise": true, "Interfaces": true, "PortMin": true, "PortMax": true, "DSCP": true}
	try := func(what string, relay, engine bool, change func(*config.Media)) {
		t.Helper()
		before, next := a.Env.Anchors(), cfg.Clone()
		change(&next.Media)
		a.reconcileMedia(next)
		after := a.Env.Anchors()
		if after["builtin"] == nil || after["rtpengine"] == nil || after["builtin"] != media.Anchor(a.relay.Load()) {
			t.Fatalf("%s: anchors %v", what, after)
		}
		if got := after["builtin"] != before["builtin"]; got != relay {
			t.Errorf("%s: another relay %v, want %v", what, got, relay)
		}
		if got := after["rtpengine"] != before["rtpengine"]; got != engine {
			t.Errorf("%s: another client of rtpengine %v, want %v", what, got, engine)
		}
		a.reconcileMedia(cfg)
	}
	try("nothing", false, false, func(*config.Media) {})
	for i := range reflect.TypeFor[config.BuiltinMedia]().NumField() {
		name := reflect.TypeFor[config.BuiltinMedia]().Field(i).Name
		try("builtin "+name, madeWith[name], false, func(m *config.Media) { changed(reflect.ValueOf(&m.Builtin).Elem().Field(i)) })
	}
	try("rtpengine", false, true, func(m *config.Media) { m.RTPEngine.Flags = []string{"trust-address"} })
	try("recording", false, false, func(m *config.Media) { changed(reflect.ValueOf(&m.Recording).Elem()) })
	try("policy", false, false, func(m *config.Media) { m.Policy.Learn = media.LearnNAT })
}

// TestSaveWithoutChange: saving the settings as they are leaves everything running
// that they describe.
func TestSaveWithoutChange(t *testing.T) {
	hss := &fakeHSS{}
	hss.start(t)
	a, _ := startIMS(t, hss, func(c *config.Config) {
		c.Media.Builtin.Address, c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = "127.0.0.1", 33100, 33199
		c.Media.RTPEngine.Address = "127.0.0.1:2223"
		c.TURN = config.TURN{Enabled: true, Listen: "127.0.0.1:0", Relay: "127.0.0.1", PortMin: 33200, PortMax: 33299, Secret: "test"}
	})
	listeners := func() map[string]*transport.Listener {
		out := map[string]*transport.Listener{}
		for name, l := range a.listeners {
			out[name] = l.l
		}
		return out
	}
	relay, anchors, turn, dia, open := a.relay.Load(), a.Env.Anchors(), a.TURN.Load(), a.DiameterNodes(), listeners()
	if relay == nil || len(anchors) != 2 || turn == nil || len(dia) != 3 || len(open) != 3 {
		t.Fatalf("running: %v, %v, %v, %v, %v", relay, anchors, turn, dia, open)
	}
	for range 2 {
		if _, err := a.Apply(a.Env.Cfg().Clone()); err != nil {
			t.Fatal(err)
		}
	}
	if a.relay.Load() != relay || !maps.Equal(a.Env.Anchors(), anchors) {
		t.Error("the media anchors are others")
	}
	if a.TURN.Load() != turn {
		t.Error("the TURN server is another one")
	}
	if !maps.Equal(a.DiameterNodes(), dia) || !maps.Equal(listeners(), open) {
		t.Error("the Diameter nodes or the listeners are others")
	}
}
