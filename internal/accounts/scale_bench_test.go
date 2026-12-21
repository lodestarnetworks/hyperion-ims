package accounts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Use the real startup loader, one UDP binding per user, with no network I/O.
func BenchmarkScaleAccounts(b *testing.B) {
	for _, n := range []int{1000, 100000} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			dir := b.TempDir()
			rows := make([]Binding, n)
			expiry := time.Now().Add(time.Hour)
			for i := range rows {
				name := fmt.Sprintf("desk%d", i)
				rows[i] = Binding{User: name, Contact: "sip:" + name + "@example.invalid", Expires: expiry, Proto: "UDP"}
			}
			data, err := json.Marshal(rows)
			if err != nil {
				b.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, "accounts-bindings.json"), data, 0600); err != nil {
				b.Fatal(err)
			}
			a, err := New(nil, dir)
			if err != nil {
				b.Fatal(err)
			}
			last := rows[n-1]
			b.Run("Counts", func(b *testing.B) {
				for b.Loop() {
					if u, c := a.Counts(); u != n || c != n {
						b.Fatal("wrong count")
					}
				}
			})
			b.Run("ExpireIdle", func(b *testing.B) {
				now := time.Now()
				for b.Loop() {
					a.expire(now)
				}
			})
			b.Run("OneAccount", func(b *testing.B) {
				for b.Loop() {
					if len(a.Bindings(last.User)) != 1 {
						b.Fatal("missing binding")
					}
				}
			})
			b.Run("Contact", func(b *testing.B) {
				for b.Loop() {
					if a.bindingFor(last.Contact) == nil {
						b.Fatal("missing contact")
					}
				}
			})
			b.Run("ContactMiss", func(b *testing.B) {
				for b.Loop() {
					if a.bindingFor("sip:missing@example.invalid") != nil {
						b.Fatal("unexpected contact")
					}
				}
			})
		})
	}
}
