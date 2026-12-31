package app

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// The carrier is still a party after the transferor leaves. Expiry or
// revocation of its grant must close the TAS bridge and release the other
// party too, even when the paid leg was the consultation call.
func TestRatedTransferRelease(t *testing.T) {
	for _, tc := range []struct {
		name     string
		attended bool
		stale    bool
		seconds  string
	}{
		{"expiry", false, false, "2"},
		{"revoked consultation", true, false, "0"},
		{"stale consultation", true, true, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			password := filepath.Join(dir, "password")
			if err := os.WriteFile(password, []byte("testing\n"), 0600); err != nil {
				t.Fatal(err)
			}
			const helper = `case "$1" in
				authorize) echo "$4" >> "$0/grants"; printf 'ALLOW\tfixture\t%s\n';;
				complete) echo "$2 $3" >> "$0/settled"; echo OK;;
			esac`
			a, newUE, carrier := tasOwnRig(t, func(cfg *config.Config) {
				cfg.TAS.Rating = config.Rating{For: "all", Command: []string{"/bin/sh", "-c", strings.Replace(helper, "%s", tc.seconds, 1), dir}}
				cfg.TAS.Scripts.EventSocket = config.EventSocket{Listen: "127.0.0.1:0", PasswordFile: password, Command: []string{"/bin/false"}}
			})
			esl := a.T.EventSocketAddr()
			if esl == "" {
				t.Fatal("event socket did not start")
			}
			alice, _ := newUE("001010000000001")
			carol, _ := newUE("001010000000003")
			received := tasHVAnswer(carol)
			origin, other := tasHVWatch(alice), tasHVWatch(carol)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			const pstn = "tel:+442079460000"
			to, first := "tel:+"+carolPhone, pstn
			if tc.attended {
				first = to
			}
			d, res, err := alice.Call(ctx, first)
			if err != nil || res.StatusCode != 200 {
				t.Fatalf("original call: %v %+v", err, res)
			}
			paid := d
			if tc.attended {
				paid, res, err = alice.Call(ctx, pstn)
				if err != nil || res.StatusCode != 200 {
					t.Fatalf("consultation call: %v %+v", err, res)
				}
				to = "sip:+442079460000@ims.example.test?Replaces=" + url.QueryEscape(paid.CallID+";to-tag="+paid.RemoteTag+";from-tag="+paid.LocalTag)
			}
			carrier.got.takeMethod(t, paid.CallID, sip.MethodInvite, "initial carrier INVITE")
			if tc.stale {
				// Neither a stale REFER nor a stale consultation should move a live call.
				stale := &ua.Dialog{CallID: d.CallID, Local: d.Local, Remote: strings.Replace(d.Remote, "tag="+d.RemoteTag, "tag=stale", 1),
					RemoteTag: "stale", Target: d.Target, RouteSet: d.RouteSet, CSeq: d.CSeq}
				res, err = alice.Send(ctx, stale, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + to + ">"})
				if err != nil || res.StatusCode != 481 {
					t.Fatalf("stale REFER: %v %+v", err, res)
				}
				d.CSeq = stale.CSeq
				bad := "sip:+442079460000@ims.example.test?Replaces=" + url.QueryEscape(paid.CallID+";to-tag=stale;from-tag="+paid.LocalTag)
				res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + bad + ">"})
				if err != nil || res.StatusCode != 202 {
					t.Fatalf("REFER with stale Replaces: %v %+v", err, res)
				}
				if status := tasHVResult(t, origin.notes, d.CallID); status != "SIP/2.0 481 Call Does Not Exist" || carrier.got.has(paid.CallID, sip.MethodInvite) {
					t.Fatalf("stale consultation %q, want rejection without re-INVITE", status)
				}
				if a.T.RatingStatus().Active != 1 || a.T.Media().Active() != 0 {
					t.Fatal("failed transfer settled the grant or retained media")
				}
				if res, err := alice.Hangup(ctx, paid); err != nil || res.StatusCode != 200 {
					t.Fatalf("hanging up consultation: %v %+v", err, res)
				}
				eventuallyApp(t, "normal settlement after rejected transfer", func() bool {
					s := a.T.RatingStatus()
					return s.Active == 0 && s.Completed == 1
				})
				_, _ = alice.Hangup(ctx, d)
				return
			}
			res, err = alice.Send(ctx, d, sip.MethodRefer, "", nil, sip.Header{Name: sip.HdrReferTo, Value: "<" + to + ">"})
			if err != nil || res.StatusCode != 202 {
				t.Fatalf("REFER: %v %+v", err, res)
			}
			if status := tasHVResult(t, origin.notes, d.CallID); status != "SIP/2.0 200 OK" {
				t.Fatalf("transfer failed: %s", status)
			}
			origin.byes.take(t, d.CallID, "transferor release")
			re := carrier.got.takeMethod(t, paid.CallID, sip.MethodInvite, "carrier re-INVITE")
			otherID := received.take(t, "", "other party INVITE").CallID()
			grants, err := os.ReadFile(filepath.Join(dir, "grants"))
			if err != nil || len(strings.Fields(string(grants))) != 1 {
				t.Fatalf("want one grant, got %q (%v)", grants, err)
			}
			id := strings.TrimSpace(string(grants))
			if tc.seconds == "0" {
				if got := tasOwnKill(t, esl, "testing", id); got != "+OK" {
					t.Fatalf("revocation failed: %s", got)
				}
			}
			bye := carrier.got.takeMethod(t, paid.CallID, sip.MethodBye, "rated carrier BYE")
			before, _, _ := re.CSeq()
			after, _, _ := bye.CSeq()
			if after <= before {
				t.Errorf("carrier BYE CSeq %d must exceed re-INVITE CSeq %d", after, before)
			}
			eventuallyApp(t, "BYE to the bridged party and release of both media endpoints", func() bool {
				return other.byes.has(otherID, sip.MethodBye) && a.T.Status().Calls == 0 && a.T.Media().Active() == 0
			})
			eventuallyApp(t, "one settled grant", func() bool {
				s := a.T.RatingStatus()
				return s.Completed == 1 && s.Active == 0 && s.Pending == 0 && s.CompletionFailures == 0
			})
			b, err := os.ReadFile(filepath.Join(dir, "settled"))
			parts := strings.Fields(string(b))
			if err != nil || len(parts) != 2 || parts[0] != id || parts[1] == "0" || (tc.seconds != "0" && parts[1] != tc.seconds) {
				t.Fatalf("settlement %q (%v), grant %s", b, err, id)
			}
		})
	}
}
