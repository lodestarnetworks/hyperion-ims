package app

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Identical registration chronology either side of an optional cold restart.
// All phones are on loopback. The second phone has the shortest lease.
func TestNewestHomeVoiceContactsSurvive(t *testing.T) {
	for _, limit := range []int{2, 5} {
		t.Run(fmt.Sprintf("limit_%d", limit), func(t *testing.T) {
			for _, test := range []struct {
				name    string
				restart bool
			}{{"continuous", false}, {"restart", true}} {
				t.Run(test.name, func(t *testing.T) {
					dir := t.TempDir()
					configure := func(c *config.Config) {
						c.Data.Dir = dir
						c.Listeners = append(c.Listeners, config.Listener{Name: "account", Proto: "udp", Address: "127.0.0.1:28060"})
						c.Accounts = config.Accounts{Enabled: true, Listeners: []string{"account"}, Domain: voiceDomain, Realm: "lab", MaxContacts: limit, Registration: config.RegTimes{Min: 60, Default: 3600, Max: 3600}}
					}
					phones := make([]*ua.UA, limit+1)
					for i := range phones {
						tr, err := ua.Listen("127.0.0.1:0")
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(tr.Close)
						phones[i], err = ua.New(tr, ua.Config{IMSI: deskNumber, Username: deskNumber, Password: deskPass, Domain: voiceDomain, PCSCF: netip.MustParseAddrPort("127.0.0.1:28060")})
						if err != nil {
							t.Fatal(err)
						}
					}
					register := func(t *testing.T, i, expires int) {
						t.Helper()
						ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
						defer cancel()
						if err := phones[i].Register(ctx, expires); err != nil {
							t.Fatal(err)
						}
					}
					check := func(t *testing.T, a *App) {
						t.Helper()
						if len(a.A.Bindings(deskNumber)) != limit {
							t.Fatal("expected contact limit to be full before final REGISTER")
						}
						register(t, limit, 1800)
						kept := make([]bool, len(phones))
						for _, b := range a.A.Bindings(deskNumber) {
							for i, p := range phones {
								if b.Contact == p.Contact {
									kept[i] = true
								}
							}
						}
						t.Logf("retained devices in registration order (oldest first) = %v", kept)
						for i, present := range kept {
							if present != (i > 0) {
								t.Errorf("device %d retained = %v, expected only device 1 to be evicted", i+1, present)
							}
						}
					}
					if !t.Run("first", func(t *testing.T) {
						a, _ := startTAS(t, configure)
						if err := a.A.Users.Put(accounts.User{Username: deskNumber, Number: deskNumber, Enabled: true, HA1: accounts.HA1(deskNumber, "lab", deskPass)}); err != nil {
							t.Fatal(err)
						}
						register(t, 0, 3600)
						register(t, 1, 600)
						for i := 2; i < limit; i++ {
							register(t, i, 1800)
						}
						if !test.restart {
							check(t, a)
						}
					}) {
						return
					}
					if test.restart {
						t.Run("fresh", func(t *testing.T) { a, _ := startTAS(t, configure); check(t, a) })
					}
				})
			}
		})
	}
}
