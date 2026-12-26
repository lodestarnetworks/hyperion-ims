package main

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
)

// One process at a time holds a data directory: a second one is refused,
// told which process holds it, until the first lets go.
func TestLockInstance(t *testing.T) {
	dir := t.TempDir()
	first, err := lockInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockInstance(dir); err == nil {
		t.Fatal("a second instance took the lock")
	} else if !errors.Is(err, errInstanceRunning) || !strings.Contains(err.Error(), "pid "+strconv.Itoa(os.Getpid())) {
		t.Fatalf("error %q", err)
	}
	first.Close()
	again, err := lockInstance(dir)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	again.Close()
}
