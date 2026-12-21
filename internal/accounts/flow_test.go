package accounts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRestartKeepsUDPAndRemoteStreamOnly(t *testing.T) {
	dir := t.TempDir()
	var saved []Binding
	until := time.Now().Add(time.Hour)
	for _, p := range []string{"UDP", "TCP", "TLS", "WS", "WSS", "SCTP"} {
		saved = append(saved, Binding{User: "desk", Contact: "sip:desk-" + p + "@192.0.2.5", Proto: p, Expires: until})
	}
	path := filepath.Join(dir, "accounts-bindings.json")
	payload, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	a, err := New(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Bindings("desk"); len(got) != 1 || got[0].Proto != "UDP" {
		t.Fatalf("restored %v", got)
	}
	select {
	case <-a.dirty:
	default:
		t.Fatal("filtered snapshot not scheduled for publication")
	}
	a.save()
	payload, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var exported []Binding
	if err = json.Unmarshal(payload, &exported); err != nil || len(exported) != 1 || exported[0].Proto != "UDP" {
		t.Fatalf("exported stale registrar state: %v, %v", exported, err)
	}
	a.SetRemote("second", "desk", saved[2:3])
	if nodes := a.RemoteNodes("desk", nil); len(nodes) != 1 || nodes[0] != "second" {
		t.Fatal("remote TLS registration lost")
	}
}
