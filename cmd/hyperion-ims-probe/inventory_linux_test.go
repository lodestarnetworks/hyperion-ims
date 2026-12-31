//go:build linux

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type inventoryBrokenOutput struct{}

func (inventoryBrokenOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestN5InventoryVerdictAndMasking(t *testing.T) {
	data := t.TempDir()
	store := filepath.Join(data, "n5-reservations")
	args := []string{"-data", data}
	check := func(args []string, exit int, exact string) {
		t.Helper()
		var buf bytes.Buffer
		if code := n5Inventory(args, &buf); code != exit || buf.String() != exact+"\n" {
			t.Fatal("unexpected exit or unmasked inventory output")
		}
	}
	check(args, 1, `{"verdict":"missing","records":0,"temporary":0,"invalid":0}`)
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	check(args, 0, `{"verdict":"empty","records":0,"temporary":0,"invalid":0}`)
	if n5Inventory(args, inventoryBrokenOutput{}) == 0 {
		t.Fatal("accepted lost output")
	}
	for _, invalid := range [][]string{
		nil, {"-data"}, {"-data", ""}, {"-data", "relative"}, {"-data", data + "/."},
		{"-data", data, "-data", data}, {"-data", data, "extra"}, {"-sensitive-value"}, {"-help"},
	} {
		check(invalid, 1, `{"verdict":"invalid_input","records":0,"temporary":0,"invalid":0}`)
	}
	const name = "n5-123456789012345678901234.json"
	file := filepath.Join(store, name)
	if err := os.WriteFile(file, []byte("https://pcf.invalid/private-resource"), 0600); err != nil {
		t.Fatal(err)
	}
	check(args, 1, `{"verdict":"nonempty","records":1,"temporary":0,"invalid":0}`)
	if err := os.Rename(file, filepath.Join(store, "."+name+".pending-123")); err != nil {
		t.Fatal(err)
	}
	check(args, 1, `{"verdict":"nonempty","records":0,"temporary":1,"invalid":0}`)
}
