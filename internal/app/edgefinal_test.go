package app

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func TestCompactFinalReplication(t *testing.T) {
	a, call := edgeIMS(t)
	ns := a.edge.calls.ns
	other := joinCluster(t, a.Cluster, "compact-peer")
	other.SetLocal([]string{"pcscf"}, nil, []string{ns}, "")
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	alice, _, d := call(ctx)
	generation := map[string]media.SessionToken{}
	for _, side := range []string{"orig", "term"} {
		key := calls.Key("pcscf", d.CallID, side)
		tok, ok := a.relay.Load().ActiveToken(key)
		if !ok {
			t.Fatal("expected both relay generations")
		}
		generation[a.edge.name(key)] = tok
	}
	if res, err := alice.Hangup(ctx, d); err != nil || res == nil || res.StatusCode != 200 {
		t.Fatalf("hangup: %v %v", res, err)
	}
	eventuallyApp(t, "both compact markers", func() bool {
		items := other.Items(ns)
		if len(items) != 2 {
			return false
		}
		for _, it := range items {
			if len(it.Data) > 200 {
				return false
			}
		}
		return true
	})
	for _, it := range other.Items(ns) {
		raw := bytes.Clone(it.Data)
		data, ok := a.edge.olderLeg(it)
		if !ok || data == nil || !bytes.Equal(raw, it.Data) {
			t.Fatal("could not export legacy form without modifying the original")
		}
		old := it
		old.Data = data
		plain, err := a.edge.calls.unsealed(old)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Version  int                 `json:"v"`
			Since    int64               `json:"since"`
			Answered time.Time           `json:"answered"`
			Audio    *media.SessionToken `json:"audio"`
			Leg      json.RawMessage     `json:"leg"`
		}
		if err := json.Unmarshal(plain, &v); err != nil || v.Version != 1 || v.Since == 0 || v.Answered.IsZero() || v.Leg != nil || v.Audio == nil || *v.Audio != generation[it.Key] {
			t.Fatalf("full identity not preserved in legacy marker: %v", err)
		}
		if again, ok := a.edge.olderLeg(old); !ok || again != nil {
			t.Fatal("changed existing legacy record")
		}
		old.Key += "other"
		if _, err := a.edge.calls.unsealed(old); err == nil {
			t.Fatal("legacy marker no longer bound to its key")
		}
		if bytes.Contains(data, []byte(d.CallID)) || bytes.Contains(raw, []byte(d.CallID)) {
			t.Fatal("record exposed the call identifier")
		}
		t.Logf("FINAL compact=%d legacy=%d exact=true", len(raw), len(data))
	}
}
