package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// asOperator runs the command as an operator types it, dispatched as main
// does (in a process of its own: it exits).
func asOperator(args string) {
	argv := strings.Fields(args)
	if argv[0] == "cluster" {
		runClusterCommand(argv[1:])
		os.Exit(0)
	}
	fs := flag.NewFlagSet("hyperion-ims", flag.ExitOnError)
	path := fs.String("config", "", "configuration file")
	_ = fs.Parse(argv)
	flag.CommandLine = fs
	if !clusterAfterFlags(*path) {
		os.Stderr.WriteString("the service would have started\n")
		os.Exit(3)
	}
	os.Exit(0)
}

func runCommand(t *testing.T, args string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestClusterCheckpointCommand$")
	cmd.Env = append(os.Environ(), "HIMS_TEST_COMMAND="+args)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestClusterCheckpointCommand: while the service holds the data
// directory the command refuses and leaves the files alone; once it is
// stopped, the checkpoint a crash left (recordings in files of their own)
// is rewritten whole, as earlier versions read it, with the configuration
// given before or after the command.
func TestClusterCheckpointCommand(t *testing.T) {
	if args := os.Getenv("HIMS_TEST_COMMAND"); args != "" {
		asOperator(args)
	}
	data := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "hyperion-ims.yaml")
	if err := os.WriteFile(cfg, []byte("data:\n  dir: "+data+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(data, "cluster")
	if err := os.MkdirAll(filepath.Join(dir, "replica.large"), 0o700); err != nil {
		t.Fatal(err)
	}
	periodic := []byte(`{"version":1,"saved":"2026-12-01T00:00:00Z","large":true,"items":[{"ns":"reg","k":"a","r":5,"n":"first","v":{}}]}`)
	path := filepath.Join(dir, "replica.json")
	if err := os.WriteFile(path, periodic, 0o600); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(strings.Repeat("A", 40<<10))
	item, _ := json.Marshal(map[string]any{"ns": "vma", "k": "box|1", "r": 6, "n": "first", "v": json.RawMessage(rec)})
	sum := sha256.Sum256([]byte("vma\x00box|1"))
	if err := os.WriteFile(filepath.Join(dir, "replica.large", hex.EncodeToString(sum[:16])+".json"), item, 0o600); err != nil {
		t.Fatal(err)
	}

	lock, err := lockInstance(data)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runCommand(t, "cluster checkpoint -config "+cfg)
	if err == nil || !strings.Contains(out, "stop it first") {
		t.Fatalf("ran beside the service: %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(path); string(b) != string(periodic) {
		t.Fatal("the checkpoint was rewritten beside the service")
	}
	lock.Close()

	for _, args := range []string{"-config " + cfg + " cluster checkpoint --full", "cluster checkpoint -config " + cfg} {
		out, err := runCommand(t, args)
		if err != nil || !strings.Contains(out, "2 items, 1 of them large") {
			t.Fatalf("%s: %v\n%s", args, err, out)
		}
		var f struct {
			Files bool              `json:"files"`
			Items []json.RawMessage `json:"items"`
		}
		b, _ := os.ReadFile(path)
		if err := json.Unmarshal(b, &f); err != nil || !f.Files || len(f.Items) != 2 {
			t.Fatalf("%s: checkpoint %.200s", args, b)
		}
	}
}

// TestChownStateSkipsLinks: the checkpoint command runs as root in a
// directory the service user can write to, so it must never hand over the
// target of a symbolic link planted there.
func TestChownStateSkipsLinks(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "system-file")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "replica.large")
	if err := os.MkdirAll(large, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(dir, "replica.json"), filepath.Join(large, "item")} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(large, "link")); err != nil {
		t.Fatal(err)
	}
	var changed []string
	old := lchown
	lchown = func(p string, _, _ int) error { changed = append(changed, p); return nil }
	defer func() { lchown = old }()
	if err := chownState(dir, 1000, 1000); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(changed, "\n")
	for _, want := range []string{filepath.Join(dir, "replica.json"), large, filepath.Join(large, "item")} {
		if !strings.Contains(got+"\n", want+"\n") {
			t.Errorf("%s was not given back to the service user; changed:\n%s", want, got)
		}
	}
	if strings.Contains(got, "link") || strings.Contains(got, "system-file") {
		t.Errorf("a symbolic link was followed or changed:\n%s", got)
	}
}
