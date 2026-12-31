package tas

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Prepaid rating of off-net calls by an external rating program, the
// contract of Lodestar's home voice rating helper:
//
//	<command> authorize <owner> <target> <call-id>
//	   -> ALLOW<TAB><reservation><TAB><seconds>[<TAB><limit reason>]
//	   -> DENY<TAB><reason>
//	<command> complete <call-id> <seconds>
//
// owner and target are E.164 digits, call-id a UUID. A refused call hears
// <prompts_dir>/<reason>.wav; an allowed one is cut off when its seconds
// run out (0: no limit), and completed with the seconds it lasted.

var (
	allowRe  = regexp.MustCompile(`^ALLOW\t([A-Za-z0-9_-]{1,80})\t(\d{1,9})(?:\t([a-z_]+))?$`)
	denyRe   = regexp.MustCompile(`^DENY\t([a-z_]{1,40})$`)
	reasonRe = regexp.MustCompile(`^[a-z_]{1,40}$`)
)

type ratedCall struct {
	id             string
	callID         string
	pending        *proxy.Request
	dialog         *proxy.Dialog
	transfer       *takeover // the side now owned by the TAS, guarded by mu
	revoked        bool
	releasing      bool
	max            int
	answered       time.Time // monotonic clock for billable duration
	fromTag, toTag string
	command        []string
	done           atomic.Bool
	cut            *time.Timer
	mu             sync.Mutex
}

type ratingTable struct {
	queue  ratingQueue
	m      sync.Map // SIP Call-ID -> *ratedCall
	grants sync.Map // UUID supplied to the external rating helper -> the same call
}

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// destination checks ownership before applying any off-network credit rules.
func (t *TAS) destination(dialled string) (string, routing.DestinationClass) {
	e := NumberingOf(t.Cfg()).E164(dialled)
	if e == "" || t.AccountNumber(e) != "" {
		return e, routing.LocalPrefix
	}
	return e, t.Routing().Classify(sip.MethodInvite, e)
}

// Assess a signed fixed identity even if a concurrent sync just removed
// its directory entry. A missing fixed account must never become a
// mobile-originated uncharged call.
func (t *TAS) offnetPolicy(s served, req *sip.Message) (allowed, charge bool) {
	acc := t.VerifyAccount(req)
	if acc == "" {
		acc = t.AccountNumber(s.key)
	} else if strings.TrimPrefix(s.key, "+") != acc {
		return false, false
	}
	return t.accountPolicy(acc)
}

// accountPolicy is offnetPolicy for an account number ("": a subscriber
// without a SIP account).
func (t *TAS) accountPolicy(acc string) (allowed, charge bool) {
	r := t.Cfg().TAS.Rating
	if acc == "" {
		return true, r.For == "all"
	}
	directory := t.Accounts()
	if directory == nil {
		return false, false
	}
	var flagged bool
	if policy, ok := directory.(interface{ OffnetPolicy(string) (bool, bool) }); ok {
		allowed, flagged = policy.OffnetPolicy(acc)
	} else {
		allowed = directory.PSTN(acc)
		if f, ok := directory.(interface{ Rated(string) bool }); ok {
			flagged = f.Rated(acc)
		} else if r.For == "flagged" {
			return false, false
		}
	}
	if !allowed {
		return false, false
	}
	switch r.For {
	case "all":
		return true, true
	case "flagged":
		return true, flagged
	default:
		return true, len(r.Command) > 0
	}
}

type ratingAnswer struct{ buf bytes.Buffer }

func (a *ratingAnswer) Write(p []byte) (int, error) {
	if len(p) > 256-a.buf.Len() {
		return 0, fmt.Errorf("rating answer too long")
	}
	return a.buf.Write(p)
}

func runRating(ctx context.Context, cmd []string, args ...string) (string, error) {
	if len(cmd) == 0 {
		return "", fmt.Errorf("no rating command")
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, cmd[0], append(append([]string{}, cmd[1:]...), args...)...)
	// Bound memory even when a helper streams output. Don't wait forever for
	// a descendant holding the pipe open after the helper exits.
	var out ratingAnswer
	c.Stdout = &out
	c.WaitDelay = 250 * time.Millisecond
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	if err := c.Run(); err != nil {
		return "", err
	}
	return strings.TrimRight(out.buf.String(), "\r\n"), nil
}

// authorizeCall asks the rating program before an off-net call. It
// replies itself (an announcement or an error) and returns false when the
// call must not go on.
func (t *TAS) authorizeCall(r *proxy.Request, s served, target string) bool {
	no := t.authorize(r, s, target)
	switch {
	case no == nil:
		return true
	case no.code != 0:
		r.Reply(no.code, no.text, no.headers)
	default:
		t.refuse(r, s, no.text)
	}
	return false
}

// ratingRefusal is why the rating program did not let a call go on: a
// status to answer with, or (code 0) the reason whose announcement plays.
type ratingRefusal struct {
	code    int
	text    string
	headers []sip.Header
}

// authorize asks the rating program before an off-net call by s and,
// when it allows the call, follows it to settle its charge. It answers
// nothing itself: it says why the call may not go on (nil when it may).
func (t *TAS) authorize(r *proxy.Request, s served, target string) *ratingRefusal {
	cfg := t.Cfg().TAS.Rating
	q := &t.rating.queue
	if !q.admit(cfg) {
		// Do not consume media ports or speech workers for overload.
		return &ratingRefusal{code: 503, text: "Rating temporarily unavailable", headers: []sip.Header{{Name: "Retry-After", Value: "1"}}}
	}
	id, callID := uuid(), r.In.CallID()
	rc := &ratedCall{id: id, callID: callID, command: cfg.Command, pending: r}
	// A second, concurrent INVITE cannot replace an outstanding reservation.
	if _, loaded := t.rating.m.LoadOrStore(callID, rc); loaded {
		q.authorized(false, false)
		return &ratingRefusal{code: 482, text: "Duplicate rated call"}
	}
	granted, failed, uncertain := false, false, false
	defer func() {
		if !granted {
			t.rating.m.CompareAndDelete(callID, rc)
		}
		q.authorizationResult(granted, failed, uncertain && !granted)
	}()
	// The provider can reserve credit and then lose its response. Write
	// the UUID first. Never retry the authorisation or guess the duration.
	if cfg.TrackGrants {
		if err := q.writeMarker(q.openMarker(id)); err != nil {
			failed = true
			t.ratingFault(err)
			return &ratingRefusal{code: 503, text: "Rating temporarily unavailable"}
		}
		uncertain = true
	}
	grant, err := runRating(r.Ctx, rc.command, "authorize", s.key, target, id)
	if err != nil {
		failed = true
		t.Log.Warn("rating unavailable", "call", id, "err", err)
		return &ratingRefusal{text: "unavailable"}
	}
	if m := denyRe.FindStringSubmatch(grant); m != nil {
		if cfg.TrackGrants {
			if e := q.removeMarker(q.openMarker(id)); e != nil {
				t.ratingFault(e)
			} else {
				uncertain = false
			}
		}
		t.Emit("tas.rating", "tas", s.key, "Call to +"+target+" refused: "+m[1], nil)
		return &ratingRefusal{text: m[1]}
	}
	m := allowRe.FindStringSubmatch(grant)
	if m == nil {
		failed = true
		t.Log.Warn("rating answer not understood", "call", id)
		return &ratingRefusal{text: "unavailable"}
	}
	secs, _ := strconv.Atoi(m[2])
	if m[3] != "" && secs == 0 {
		failed = true
		return &ratingRefusal{text: "unavailable"}
	}
	granted = true
	rc.max = secs
	t.rating.grants.Store(id, rc)
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 {
			rc.mu.Lock()
			if rc.answered.IsZero() && !rc.done.Load() {
				rc.answered = time.Now()
				rc.fromTag, rc.toTag = r.In.FromTag(), resp.ToTag()
				d := t.capture(r, b, resp)
				rc.pending = nil
				rc.dialog = d

				if secs > 0 && !rc.done.Load() {
					rc.cut = time.AfterFunc(time.Duration(secs)*time.Second, func() {
						// A panic here ends this cut-off only, logged and
						// counted: a call it did not end goes on, and is
						// settled when it ends.
						defer safe.Recover(t.Log, "tas rating cut-off")
						rc.mu.Lock()
						if rc.done.Load() {
							rc.mu.Unlock()
							return
						}
						// The cut-off owns settlement, including when closing
						// the bridge ends the TAS's own dialog first.
						rc.revoked = true
						releasing := rc.releasing
						rc.releasing = true
						tk := rc.transfer
						rc.mu.Unlock()
						// A concurrent helper revocation already sends both
						// BYEs. The allowance still caps the settlement.
						if releasing {
							t.finishRatedCall(rc)
							return
						}
						defer func() {
							rc.mu.Lock()
							rc.releasing = false
							rc.mu.Unlock()
						}()
						t.stopRatedTransfer(tk)
						t.Emit("tas.rating", "tas", s.key, "Call cut off: its time allowance is used", nil)
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						t.Node.Terminate(ctx, d, `SIP;cause=200;text="Call time allowance used"`, 4*time.Second)
						t.finishRatedCall(rc)
					})
				}
			}
			revoked := rc.revoked
			rc.mu.Unlock()
			if revoked {
				t.revokeRatedCall(rc)
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
	prevDone := r.OnDone
	r.OnDone = func(final *sip.Message) {
		if final == nil || final.StatusCode/100 != 2 {
			t.finishRatedCall(rc)
		}
		if prevDone != nil {
			prevDone(final)
		}
	}
	return nil
}

// Track dialog CSeq for a possible future cutoff. A late BYE for an earlier
// dialog with the same Call-ID must never settle a newer reservation.
func (t *TAS) ratedDialog(r *proxy.Request) *ratedCall {
	v, ok := t.rating.m.Load(r.In.CallID())
	if !ok {
		return nil
	}
	rc := v.(*ratedCall)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.dialog == nil || rc.done.Load() {
		return nil
	}
	from, to := r.In.FromTag(), r.In.ToTag()
	if !(from == rc.fromTag && to == rc.toTag || from == rc.toTag && to == rc.fromTag) {
		return nil
	}
	rc.dialog.Seen(r.In, r.Out)
	return rc
}

// isRevoked reports whether the rating helper has revoked rc or the
// allowance has expired. A revoked reservation is its revocation's to settle,
// once both legs confirm its BYE (2xx or 481), or the helper's next pass
// when they do not; or by its cut-off at the allowance. The end of the
// call seen anywhere else settles it no more: a BYE in the call that
// passes the TAS's entry (OnRequest) says only that its sender's leg is
// over, as the BYE has yet to reach the other, and the end of a dialog of
// the TAS's own in the call (placedOver, release) only that the TAS's
// leg is. Settled there while the leg the revocation's BYE did not reach
// may still be up, the reservation would be gone from uuid_exists, and
// that leg never revoked again.
func (rc *ratedCall) isRevoked() bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return rc.revoked
}

// ratedCallIn is the reservation of the rated call in the dialog of a
// Call-ID whose INVITE had From tag from and whose answer at the TAS's
// entry had To tag to, once answered there, or nil. One not yet answered
// is settled by its INVITE's outcome (authorize), and one of another
// dialog with the same Call-ID is not this dialog's to settle
// (ratedDialog).
//
// Nor is one the rating helper has revoked (isRevoked): its revocation
// settles it once both legs confirm their BYE, and leaves it for the
// helper's next pass when they do not, the TAS answering 481 for its own
// leg, which has gone. The revocation's BYE to the TAS's leg ends that
// leg, and its end (placedOver) may run while the revocation is
// releasing the reservation or just after: the TAS's dialog answers the
// BYE before it ends, and its end hooks run first.
func (t *TAS) ratedCallIn(callID, from, to string) *ratedCall {
	v, ok := t.rating.m.Load(callID)
	if !ok {
		return nil
	}
	rc := v.(*ratedCall)
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.dialog == nil || rc.done.Load() || rc.revoked || rc.fromTag != from || rc.toTag != to {
		return nil
	}
	return rc
}

// Check the reservation's own pointer before releasing it; a delayed timer
// cannot settle a newer call that reused a SIP Call-ID.
func (t *TAS) finishRatedCall(rc *ratedCall) {
	if !t.rating.m.CompareAndDelete(rc.callID, rc) {
		return
	}
	t.rating.grants.CompareAndDelete(rc.id, rc)
	if !rc.done.CompareAndSwap(false, true) {
		return
	}
	rc.mu.Lock()
	if rc.cut != nil {
		rc.cut.Stop()
	}
	at := rc.answered
	tk, revoked := rc.transfer, rc.revoked
	rc.mu.Unlock()
	// An ordinary BYE can pass the entry as the transfer claims the
	// dialog. Do not leave a transfer running on a settled grant.
	if !revoked {
		t.stopRatedTransfer(tk)
	}
	secs := 0
	if !at.IsZero() {
		secs = max(0, int(math.Ceil(time.Since(at).Seconds())))
		if rc.max > 0 && secs > rc.max {
			secs = rc.max
		}
	}
	t.submitSettlement(&settlement{id: rc.id, seconds: secs, command: rc.command})
}

// refuse answers a call that may not go on with the reason's recording
// (or a tone), then hangs up.
func (t *TAS) refuse(r *proxy.Request, s served, reason string) {
	if !reasonRe.MatchString(reason) {
		reason = "unavailable"
	}
	dir := t.Cfg().TAS.Rating.PromptsDir
	t.startApp(r, s, "refused ("+reason+")", func(c *Call) {
		if dir != "" {
			if a, err := mrf.LoadWAV(filepath.Join(dir, reason+".wav")); err == nil {
				_ = c.Play(mrf.Clip(a))
				return
			}
		}
		text := map[string]string{"no_credit": "You do not have enough credit for this call.", "destination_barred": "Calls to this number are not allowed.",
			"inactive": "Your service is not active.", "call_in_progress": "You already have a call in progress."}[reason]
		if text == "" {
			text = "This call cannot be connected."
		}
		src, _ := mrf.Tone("sit")
		_ = c.Play(src)
		_ = c.Say(text)
	})
}
