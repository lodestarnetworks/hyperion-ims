package app

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// Keep real UDP media through the built-in relay, but make the answer
// control plane fail for one endpoint. Check the actual tags passed to the
// anchor: an external engine identifies the parties by these tags.
type requiredAnchor struct {
	media.Anchor
	refused      []byte
	tags         chan string
	deletes      atomic.Int32
	refuseUpdate atomic.Bool
}

func (a *requiredAnchor) Offer(ctx context.Context, d media.SDP) ([]byte, error) {
	if a.refuseUpdate.Load() {
		select {
		case a.tags <- d.CalleeTag:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return d.Body, media.ErrNoPorts
	}
	return a.Anchor.Offer(ctx, d)
}

func (a *requiredAnchor) Answer(ctx context.Context, d media.SDP) ([]byte, error) {
	select {
	case a.tags <- d.CalleeTag:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if bytes.Equal(d.Body, a.refused) {
		return d.Body, media.ErrNoPorts
	}
	return a.Anchor.Answer(ctx, d)
}

func (a *requiredAnchor) Delete(ctx context.Context, key string) (media.Stats, error) {
	a.deletes.Add(1)
	return a.Anchor.Delete(ctx, key)
}

// TestRequiredRelayForks drives a single carrier INVITE. A failed early
// answer is followed by a caller CANCEL or a different winning fork,
// optionally after another early dialog already carried audio. A late,
// unusable 200 must be released without disturbing the winning call.
func TestRequiredRelayForks(t *testing.T) {
	for _, mode := range []string{"caller-cancel", "winner-and-late-failure", "successful-early-media"} {
		t.Run(mode, func(t *testing.T) {
			carrier, backup := newCarrier(t), newCarrier(t)
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			requests := make(chan *sip.Message, 16)
			carrier.tr.SetHandler(func(m *sip.Message) {
				if m.Method == sip.MethodBye || m.Method == sip.MethodCancel {
					carrier.tr.Respond(m, 200, "OK", "")
				}
				select {
				case requests <- m:
				case <-ctx.Done():
				}
			})
			hss := &fakeHSS{}
			hss.start(t)
			a, newUE := startIMS(t, hss, func(c *config.Config) {
				c.SCSCF.Media, c.PCSCF.Media = "builtin", "none"
				c.Media.Builtin.Address = "127.0.0.1"
				c.Media.Builtin.PortMin, c.Media.Builtin.PortMax = 19400, 19419
				c.Routing.Trunks = []config.Trunk{
					{ID: "main", Enabled: true, Address: carrier.tr.Local().String(), Transport: "udp", AnchorMedia: true, RequireMediaRelay: true},
					{ID: "backup", Enabled: true, Address: backup.tr.Local().String(), Transport: "udp", AnchorMedia: true},
				}
				c.Routing.Rules = []config.Rule{{ID: "lab", Enabled: true, Match: config.Match{Direction: "originating", Number: "^4420"}, Action: "route", Trunks: []string{"main", "backup"}}}
			})
			u := newUE("001010000000001")
			if err := u.Register(ctx, 600); err != nil {
				t.Fatal(err)
			}
			phone, winner, loser := rtpSocket(t), rtpSocket(t), rtpSocket(t)
			u.MediaPort = portOf(phone)
			old := a.Env.Anchors()
			anchor := &requiredAnchor{Anchor: old["builtin"], refused: pcmaSDP(portOf(loser)), tags: make(chan string, 8)}
			a.Env.SetAnchors(map[string]media.Anchor{"builtin": anchor})
			defer a.Env.SetAnchors(old)
			free := a.relay.Load().FreePorts()
			var leaked atomic.Bool
			ringing := make(chan *sip.Message, 1)
			progress := make(chan *sip.Message, 1)
			u.OnProvisional = func(m *sip.Message) {
				if mode == "successful-early-media" && m.ToTag() == "announcement" && m.StatusCode == 183 {
					select {
					case progress <- m:
					default:
					}
				} else if len(m.SDP()) > 0 {
					leaked.Store(true)
				}
				if m.StatusCode == 180 {
					select {
					case ringing <- m:
					default:
					}
				}
			}
			type result struct {
				dialog   *ua.Dialog
				response *sip.Message
				err      error
			}
			const target = "tel:+442079460001"
			done := make(chan result, 1)
			go func() {
				dialog, res, err := u.Call(ctx, target)
				done <- result{dialog, res, err}
			}()
			request := func(method, tag string) *sip.Message {
				t.Helper()
				select {
				case m := <-requests:
					if (method != "" && m.Method != method) || m.ToTag() != tag {
						t.Fatalf("expected %s for %q, got %s for %q", method, tag, m.Method, m.ToTag())
					}
					return m
				case <-ctx.Done():
					t.Fatalf("missing %s for %q", method, tag)
					return nil
				}
			}
			expectTag := func(tag string) {
				t.Helper()
				select {
				case got := <-anchor.tags:
					if got != tag {
						t.Errorf("relay negotiation used callee tag %q, want %q", got, tag)
					}
				case <-ctx.Done():
					t.Fatalf("relay never saw SDP from %s", tag)
				}
			}
			inv := request(sip.MethodInvite, "")
			reply := func(code int, tag string, body []byte) {
				t.Helper()
				resp := sip.NewResponse(inv, code, sip.ReasonPhrase(code), tag)
				resp.Add(sip.HdrContact, "<sip:carrier@"+carrier.tr.Local().String()+">")
				for _, rr := range inv.Values(sip.HdrRecordRoute) {
					resp.Add(sip.HdrRecordRoute, rr)
				}
				if body != nil {
					resp.SetBody("application/sdp", body)
				}
				if err := carrier.tr.Send(resp, inv.Recv.Src); err != nil {
					t.Fatal(err)
				}
			}

			reply(183, "early", anchor.refused)
			expectTag("early")
			if mode == "caller-cancel" {
				reply(180, "early", nil)
				select {
				case m := <-ringing:
					n, _, _ := m.CSeq()
					stop := proxy.NewRequest(sip.MethodCancel, target, m.Get(sip.HdrFrom), "<"+target+">", m.CallID(), int(n))
					stop.Prepend(sip.HdrVia, m.First(sip.HdrVia))
					stop.Add(sip.HdrRoute, "<sip:"+u.Cfg.PCSCF.String()+";lr>")
					for _, rr := range u.ServiceRoute {
						stop.Add(sip.HdrRoute, rr)
					}
					if err := u.T.Send(stop, u.Cfg.PCSCF); err != nil {
						t.Fatal(err)
					}
				case <-ctx.Done():
					t.Fatal("no ringing response")
				}
				stop := request(sip.MethodCancel, "")
				n, _, _ := inv.CSeq()
				nc, _, _ := stop.CSeq()
				if inv.CallID() != stop.CallID() || n != nc || inv.First(sip.HdrVia) != stop.First(sip.HdrVia) {
					t.Fatal("CANCEL did not match downstream INVITE")
				}
				reply(487, "early", anchor.refused)
				request(sip.MethodAck, "early")
				got := <-done
				if got.err == nil || got.response == nil || got.response.StatusCode != 487 || len(got.response.Body) != 0 {
					t.Fatal("cancelled call did not return a bodyless 487")
				}
			} else {
				var seq uint16
				if mode == "successful-early-media" {
					// A third fork announces the call on a different RTP endpoint.
					// Latch that peer, then make the final answer change it.
					early := rtpSocket(t)
					reply(183, "announcement", pcmaSDP(portOf(early)))
					expectTag("announcement")
					select {
					case m := <-progress:
						dst := sdpTarget(t, m.SDP())
						if int(dst.Port()) == portOf(early) {
							t.Fatal("early media bypassed the relay")
						}
						rtpBetween(t, phone, early, dst, sdpTarget(t, inv.SDP()), 3, &seq)
					case <-ctx.Done():
						t.Fatal("missing relayed early answer")
					}
				}
				reply(200, "winner", pcmaSDP(portOf(winner)))
				expectTag("winner")
				got := <-done
				if got.err != nil || got.response == nil || got.response.StatusCode != 200 || got.response.ToTag() != "winner" {
					t.Fatalf("winning dialog failed: %v", got.err)
				}
				request(sip.MethodAck, "winner")
				up, down := sdpTarget(t, got.response.SDP()), sdpTarget(t, inv.SDP())
				if int(up.Port()) == portOf(winner) || int(down.Port()) == portOf(phone) {
					t.Fatal("unanchored offer or answer")
				}
				rtpBetween(t, phone, winner, up, down, 4, &seq)
				reply(200, "late", anchor.refused)
				expectTag("late")
				// The UDP transport dispatches each request on its own goroutine.
				first, bye := request("", "late"), request("", "late")
				if first.Method == sip.MethodBye {
					first, bye = bye, first
				}
				if first.Method != sip.MethodAck || bye.Method != sip.MethodBye {
					t.Fatal("expected one ACK and one BYE for the late dialog")
				}
				if first.CallID() != inv.CallID() || bye.CallID() != inv.CallID() {
					t.Fatal("wrong fork released")
				}
				reply(200, "late", anchor.refused)
				if request(sip.MethodAck, "late").First(sip.HdrVia) != first.First(sip.HdrVia) {
					t.Fatal("late ACK was rebuilt")
				}
				if a.Calls.LiveCount() == 0 || anchor.deletes.Load() != 0 || a.Env.Routing().Trunk("main").Active.Load() != 1 {
					t.Fatal("late refusal tore down the winning dialog")
				}
				rtpBetween(t, phone, winner, up, down, 4, &seq)
				// The failed late answer must not change the dialog remembered
				// by the anchor. Force a caller UPDATE to observe the stored tag.
				anchor.refuseUpdate.Store(true)
				if res, err := u.Send(ctx, got.dialog, sip.MethodUpdate, "application/sdp", pcmaSDP(portOf(phone))); err != nil || res == nil || res.StatusCode != 488 {
					t.Fatalf("expected failed UPDATE to return 488, got %v %v", res, err)
				}
				expectTag("winner")
				rtpBetween(t, phone, winner, up, down, 4, &seq)
				if res, err := u.Hangup(ctx, got.dialog); err != nil || res == nil || res.StatusCode != 200 {
					t.Fatalf("winner BYE: %v", err)
				}
				request(sip.MethodBye, "winner")
				if a.Env.M.RelayRejected.With("answer", "no_ports").Value() != 1 || a.Env.M.RelayRejected.With("dialog", "no_ports").Value() != 1 {
					t.Fatal("expected one late answer refusal and one UPDATE refusal")
				}
			}
			eventuallyApp(t, "required media and trunk cleanup", func() bool {
				sess, avail, _, _ := a.relay.Load().Capacity()
				return sess == 0 && avail == free && a.Calls.LiveCount() == 0 && a.Env.Routing().Trunk("main").Active.Load() == 0 && anchor.deletes.Load() == 1
			})
			if leaked.Load() || len(anchor.tags) != 0 || backup.inviteCount() != 0 || a.Env.M.RelayRejected.With("provisional", "no_ports").Value() != 1 {
				t.Fatal("unexpected early SDP, repeated negotiation, failover or refusal count")
			}
		})
	}
}
