package core

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// answered notes the answers of phones, in the order that they came in, at a time.
func answered(e *Env, key string, at time.Time, tags ...string) map[string]*proxy.Dialog {
	dialogs := map[string]*proxy.Dialog{}
	for _, tag := range tags {
		d := &proxy.Dialog{}
		e.Calls.Update(key, func(c *calls.Call) {
			if !noteAnswer(c, answer{tag: tag, at: at, dialog: d}) {
				c.Data["dialog"] = d
			}
		})
		e.Calls.Answer(key, tag)
		dialogs[tag] = d
	}
	return dialogs
}

// TestAnswersOfALeg: the phones a and b have answered a call, in this order. The leg
// goes on with one that is up, whoever hangs up the other, and ends with the last.
// A party that writes a tag which no phone has ends it, as it always has.
func TestAnswersOfALeg(t *testing.T) {
	const key = "scscf|c1|orig"
	for _, tc := range []struct {
		name, does string // the caller acknowledges and hangs up a phone; or the phone leaves
		with       string // the phone that the leg goes on with, "" when it ends with the last of these
	}{
		{"the caller keeps the first", "ack a, ack b, bye b", "a"},
		{"the caller keeps none, the second goes first", "ack a, ack b, bye b, bye a", ""},
		{"the caller keeps the second", "ack a, ack b, bye a", "b"},
		{"the caller keeps none, the first goes first", "ack a, ack b, bye a, bye b", ""},
		{"the first phone leaves", "ack a, ack b, leave a", "b"},
		{"the caller and the first phone hang up at once", "ack a, ack b, bye a, leave a", "b"},
		{"the caller and the second phone hang up at once", "ack a, ack b, bye b, leave b", "a"},
		{"the caller hangs up the second before its ACK", "ack a, bye b, ack b", "a"},
		{"the hang-up of the first overtakes the ACK of the second", "ack a, soon ack b, bye a", "b"},
		{"the caller hangs up and ignores the second", "ack a, bye a", ""},
		{"a tag that no phone has", "ack a, ack b, bye x", ""},
		{"no tag", "ack a, ack b, bye", ""},
	} {
		for _, emergency := range []bool{false, true} {
			e := &Env{Calls: calls.NewTable(10, "")}
			e.Calls.Start(&calls.Call{Key: key, CallID: "c1", FromTag: "caller", Emergency: emergency})
			var at time.Time // long ago
			if strings.Contains(tc.does, "soon") {
				at = time.Now()
			}
			dialogs := answered(e, key, at, "a", "b")
			live, does := true, strings.Split(tc.does, ", ")
			for i, step := range does {
				what, tag, _ := strings.Cut(strings.TrimPrefix(step, "soon "), " ")
				from, to := "<sip:x@test>;tag=caller", "<sip:y@test>"
				if tag != "" {
					to += ";tag=" + tag
				}
				if what == "leave" {
					from, to = to, from
				}
				if what == "ack" {
					ack := func() { e.Acknowledged(key, dialogRequest(sip.MethodAck, 1, from, to)) }
					if strings.HasPrefix(step, "soon ") {
						time.AfterFunc(20*time.Millisecond, ack)
					} else {
						ack()
					}
					continue
				}
				ends, _ := e.HungUp(key, dialogRequest(sip.MethodBye, 2, from, to))
				live = !ends
				if emergency {
					if live {
						t.Errorf("%s, an emergency call: it goes on after %q", tc.name, step)
					}
					break
				}
				if last := i == len(does)-1; !live && !last {
					t.Errorf("%s: it has ended with %q", tc.name, step)
				}
			}
			if emergency {
				continue
			}
			c, _ := e.Calls.Snapshot(key)
			if !live != (tc.with == "") || live && (c.ToTag != tc.with || e.Calls.Value(key, "dialog") != any(dialogs[tc.with])) {
				t.Errorf("%s: goes on %v, with %q; want %q", tc.name, live, c.ToTag, tc.with)
			}
		}
	}
}

// TestSessionDescriptionsOfLaterAnswers: once a phone has answered, the relay has
// its audio, and what other phones write does not get past the relay: the caller is
// given what it was given for the first, or nothing where that will not do.
func TestSessionDescriptionsOfLaterAnswers(t *testing.T) {
	e, key, ctx := relayEnv(t), calls.Key("scscf", "c1", "orig"), context.Background()
	ml := leg(t, e, key, "c1")
	caller, first := newRTPPeer(t, "127.0.0.1", 0x1111), newRTPPeer(t, "127.0.0.1", 0x2222)
	offer, err := ml.Pass(ctx, SDPOffer, true, "caller-tag", audioSDP("127.0.0.1", caller.port()))
	if err != nil {
		t.Fatal(err)
	}
	pass := func(code, kind int, tag string, port int) *sip.Message {
		t.Helper()
		resp := &sip.Message{StatusCode: code, Headers: []sip.Header{{Name: sip.HdrTo, Value: "<sip:y@test>;tag=" + tag}}}
		resp.SetBody("application/sdp", audioSDP("127.0.0.1", port))
		if err := ml.PassResponse(ctx, KindOf(kind, resp), resp, netip.Addr{}); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	given := pass(200, SDPAnswer, "a", first.port())
	answered(e, key, time.Time{}, "a")
	const other = 45998 // another phone, whose port nobody is to learn or to send to
	if got := pass(200, SDPAnswer, "b", other); string(got.Body) != string(given.Body) {
		t.Errorf("for the second answer the caller got\n%s\nwant\n%s", got.Body, given.Body)
	}
	answered(e, key, time.Time{}, "b")
	for _, got := range []*sip.Message{pass(183, SDPAnswer, "c", other), pass(200, SDPOffer, "d", other)} {
		if len(got.Body) > 0 || got.ContentType() != "" {
			t.Errorf("the caller got this in a %d:\n%s", got.StatusCode, got.Body)
		}
	}
	caller.send(t, relayAt(t, given.Body))
	if ssrc, _, ok := first.recv(2 * time.Second); !ok || ssrc != caller.ssrc {
		t.Error("the first phone does not hear the caller any more")
	}
	first.send(t, relayAt(t, offer))
	if ssrc, _, ok := caller.recv(2 * time.Second); !ok || ssrc != first.ssrc {
		t.Error("the caller does not hear the first phone any more")
	}
}

// TestLaterAnswerWithoutTheRelay: the relay has no port left. The call goes on without
// it, and so does the answer of a second phone, which the caller may well keep.
func TestLaterAnswerWithoutTheRelay(t *testing.T) {
	e, key, ctx := relayEnv(t), calls.Key("scscf", "c1", "orig"), context.Background()
	full, err := media.NewRelay([]media.Interface{{Bind: netip.MustParseAddr("127.0.0.1")}}, 44200, 44201, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.SetAnchors(map[string]media.Anchor{"builtin": full})
	ml := leg(t, e, key, "c1")
	if _, err := ml.Pass(ctx, SDPOffer, true, "caller-tag", audioSDP("127.0.0.1", 45994)); err == nil {
		t.Fatal("the relay had a port left")
	}
	for i, tag := range []string{"a", "b"} {
		own := audioSDP("127.0.0.1", 45998+2*i)
		resp := &sip.Message{StatusCode: 200, Headers: []sip.Header{{Name: sip.HdrTo, Value: "<sip:y@test>;tag=" + tag}}}
		resp.SetBody("application/sdp", own)
		_ = ml.PassResponse(ctx, SDPAnswer, resp, netip.Addr{})
		answered(e, key, time.Time{}, tag)
		if string(resp.Body) != string(own) {
			t.Errorf("for the answer of %s the caller got\n%s", tag, resp.Body)
		}
	}
}

// TestManyPhonesRing: more phones ring early than answers are kept of. That of the one
// which answers is kept all the same.
func TestManyPhonesRing(t *testing.T) {
	ml := &MediaLeg{}
	for i := range 2 * maxAnswers {
		ml.hear(strconv.Itoa(i), answerSDP{}, false)
	}
	ml.hear("a", answerSDP{given: []byte("v=0")}, true)
	if len(ml.answers) != maxAnswers+1 || ml.heard("a").given == nil {
		t.Errorf("%d answers kept, and of the one that counts %q", len(ml.answers), ml.heard("a").given)
	}
}

// TestAnswerAfterTheEnd: an answer comes just as the call ends. The relay makes no
// session of it, which would be nobody's to end, and the caller does not learn where
// the phone is. For an emergency call it does as it always has.
func TestAnswerAfterTheEnd(t *testing.T) {
	for _, emergency := range []bool{false, true} {
		e, key, ctx := relayEnv(t), calls.Key("scscf", "c1", "orig"), context.Background()
		e.Calls.Start(&calls.Call{Key: key, CallID: "c1", FromTag: "caller-tag", Emergency: emergency})
		ml := e.AnchorLeg("builtin", key, "c1", "caller-tag", MediaOptions{})
		if _, err := ml.Pass(ctx, SDPOffer, true, "caller-tag", audioSDP("127.0.0.1", 45996)); err != nil {
			t.Fatal(err)
		}
		e.Calls.End(key, 200, "BYE", "caller")
		resp := &sip.Message{StatusCode: 200, Headers: []sip.Header{{Name: sip.HdrTo, Value: "<sip:y@test>;tag=a"}}}
		resp.SetBody("application/sdp", audioSDP("127.0.0.1", 45998))
		if err := ml.PassResponse(ctx, SDPAnswer, resp, netip.Addr{}); err != nil {
			t.Fatal(err)
		}
		if n := len(e.Anchor("builtin").(*media.Relay).Sessions()); (n == 1) != emergency || (len(resp.Body) > 0) != emergency {
			t.Errorf("emergency %v: %d sessions, and the caller got %q", emergency, n, resp.Body)
		}
	}
}
