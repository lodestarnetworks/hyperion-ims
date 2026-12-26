package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// pcmuOnly is an offer with no codec in common with the TAS's PCMA-only
// media in startTAS.
func pcmuOnly(port int) []byte {
	return []byte(fmt.Sprintf("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"+
		"m=audio %d RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=ptime:20\r\na=sendrecv\r\n", port))
}

// scriptPID waits for a script to write its process ID.
func scriptPID(t *testing.T, file string) int {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if b, err := os.ReadFile(file); err == nil {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			if pid > 0 {
				t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the script did not start (%s)", file)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// reaped waits until a process has exited and been waited for: no
// /proc entry, not even a zombie's.
func reaped(t *testing.T, what string, pid int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return
		}
		if time.Now().After(deadline) {
			state := "?"
			if f := strings.Fields(string(stat)); len(f) > 2 {
				state = f[2]
			}
			t.Fatalf("%s: script process %d still there (state %s) %v after its call failed", what, pid, state, within)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestTASTrustScriptNotAnswered (TAS-03): a script whose call the TAS
// cannot answer (no codec in common with the caller) is stopped and its
// process reaped, also when it writes more than anyone reads.
func TestTASTrustScriptNotAnswered(t *testing.T) {
	dir := t.TempDir()
	quiet := filepath.Join(dir, "quiet.sh")
	if err := os.WriteFile(quiet, []byte(`#!/bin/sh
echo $$ > "$1.tmp"; mv "$1.tmp" "$1"
while IFS= read -r line; do [ "$line" = start ] && break; done
printf 'answer\n'
IFS= read -r r1
echo "reply:$r1" > "$1.done"
`), 0o755); err != nil {
		t.Fatal(err)
	}
	// It keeps writing commands and ignores its input closing.
	noisy := filepath.Join(dir, "noisy.sh")
	if err := os.WriteFile(noisy, []byte(`#!/bin/sh
echo $$ > "$1.tmp"; mv "$1.tmp" "$1"
while IFS= read -r line; do [ "$line" = start ] && break; done
while :; do printf 'answer\n'; done
`), 0o755); err != nil {
		t.Fatal(err)
	}
	_, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{
			{Number: "742", App: "script", Command: []string{"/bin/sh", quiet, filepath.Join(dir, "quiet.pid")}},
			{Number: "743", App: "script", Command: []string{"/bin/sh", noisy, filepath.Join(dir, "noisy.pid")}},
		}
	})
	alice, _ := newUE("001010000000001")
	alice.MediaSDP = pcmuOnly
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, res, _ := alice.Call(ctx, "sip:742@"+testDomain+";user=phone"); res == nil || res.StatusCode != 488 {
		t.Fatalf("call with no codec in common: %+v, want 488", res)
	}
	pid := scriptPID(t, filepath.Join(dir, "quiet.pid"))
	reaped(t, "quiet script", pid, 8*time.Second)
	if b, err := os.ReadFile(filepath.Join(dir, "quiet.pid.done")); err != nil || strings.TrimSpace(string(b)) != "reply:" {
		t.Fatalf("the script's input was not closed: %q %v", b, err)
	}

	if _, res, _ := alice.Call(ctx, "sip:743@"+testDomain+";user=phone"); res == nil || res.StatusCode != 488 {
		t.Fatalf("call with no codec in common: %+v, want 488", res)
	}
	reaped(t, "noisy script", scriptPID(t, filepath.Join(dir, "noisy.pid")), 12*time.Second)
}

// TestTASTrustScriptLimit (TAS-03): at most tas.scripts.max_running
// script processes run at once; calls beyond that are answered 503 until
// one has ended.
func TestTASTrustScriptLimit(t *testing.T) {
	dir := t.TempDir()
	hold := filepath.Join(dir, "hold.sh")
	if err := os.WriteFile(hold, []byte(`#!/bin/sh
while IFS= read -r line; do [ "$line" = start ] && break; done
while [ ! -e "$1" ]; do sleep 0.1; done
printf 'reject\t486\n'
IFS= read -r r1
`), 0o755); err != nil {
		t.Fatal(err)
	}
	release := filepath.Join(dir, "release")
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Scripts.MaxRunning = 2
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: "744", App: "script", Command: []string{"/bin/sh", hold, release}}}
	})
	alice, _ := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	call := func() int {
		_, res, _ := alice.Call(ctx, "sip:744@"+testDomain+";user=phone")
		if res == nil {
			return 0
		}
		return res.StatusCode
	}
	var wg sync.WaitGroup
	held := make([]int, 2)
	for i := range held {
		wg.Add(1)
		go func() {
			defer wg.Done()
			held[i] = call()
		}()
	}
	eventuallyApp(t, "two scripts running", func() bool { return a.T.ScriptsRunning() == 2 })
	if code := call(); code != 503 {
		t.Fatalf("a third script while two run: %d, want 503", code)
	}
	if err := os.WriteFile(release, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if held[0] != 486 || held[1] != 486 {
		t.Fatalf("held calls: %v, want 486 from the scripts", held)
	}
	eventuallyApp(t, "scripts reaped", func() bool { return a.T.ScriptsRunning() == 0 })
	if code := call(); code != 486 {
		t.Fatalf("a script after the others ended: %d, want 486", code)
	}
}
