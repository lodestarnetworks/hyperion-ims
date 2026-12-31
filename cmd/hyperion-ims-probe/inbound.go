package main

import (
	"context"
	"fmt"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

type inboundCheck func(context.Context, int) inboundResult

type inboundResult struct {
	attempted, aliasMissing, wrongTarget, releaseFailed bool
	reachedAt                                           time.Time
}

type inboundReport struct {
	Eligible        int      `json:"eligible"`
	Attempted       int      `json:"attempted"`
	AliasMissing    int      `json:"missing_alias"`
	WrongTarget     int      `json:"wrong_target"`
	ReleaseFailures int      `json:"release_failures"`
	Reachable       int      `json:"reachable"`
	Missing         int      `json:"still_missing"`
	T50             *float64 `json:"t50_ms"`
	T95             *float64 `json:"t95_ms"`
	T99             *float64 `json:"t99_ms"`
	T100            *float64 `json:"t100_ms"`
}

// Probe every selected identity once after the waves, including any whose
// refresh failed. An old binding can still work. Times are upper bounds from
// the first refresh slot to proof at the recipient, including sweep time.
func measureInbound(parent context.Context, start time.Time, order []int, check inboundCheck) *inboundReport {
	ctx, stop := context.WithTimeout(parent, 2*time.Minute)
	defer stop()
	deadline, _ := ctx.Deadline()
	r := &inboundReport{Eligible: len(order)}
	for _, id := range order {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		setup, cancel := context.WithTimeout(ctx, 3*time.Second)
		v := check(setup, id)
		cancel()
		if v.aliasMissing {
			r.AliasMissing++
		}
		if v.attempted {
			r.Attempted++
		}
		if v.wrongTarget {
			r.WrongTarget++
		}
		if v.releaseFailed {
			r.ReleaseFailures++
		}
		if v.reachedAt.IsZero() {
			continue
		}
		r.Reachable++
		ms := float64(v.reachedAt.Sub(start)) / float64(time.Millisecond)
		mark := func(dst **float64, percent int) {
			if *dst == nil && r.Reachable*100 >= percent*r.Eligible {
				*dst = &ms
			}
		}
		mark(&r.T50, 50)
		mark(&r.T95, 95)
		mark(&r.T99, 99)
		mark(&r.T100, 100)
	}
	r.Missing = r.Eligible - r.Reachable
	return r
}

// Dial only a locally constructed disposable alias confirmed by the lab
// profile. Do not use an arbitrary target from a registration response.
func inboundTarget(associated []string, id int) string {
	if id < 0 || id >= 999 {
		return ""
	}
	want := fmt.Sprintf("tel:+447700900%03d", id+1)
	for _, uri := range associated {
		if sip.StripAngle(uri) == want {
			return want
		}
	}
	return ""
}

func inboundCalls(users []*ua.UA) inboundCheck {
	return func(ctx context.Context, id int) inboundResult {
		caller, callee := users[(id+1)%len(users)], users[id]
		target := inboundTarget(callee.Associated, id)
		if target == "" {
			return inboundResult{aliasMissing: true}
		}
		acks := make(chan *sip.Message, 4)
		callee.SetOnAck(func(m *sip.Message) {
			select {
			case acks <- m:
			default:
			}
		})
		defer callee.SetOnAck(nil)
		out := inboundResult{attempted: true}
		d, _, err := caller.Call(ctx, target)
		if err != nil {
			return out
		}
		peer := callee.Dialog(d.CallID)
		if peer == nil || peer.Caller || peer.LocalTag != d.RemoteTag || peer.RemoteTag != d.LocalTag {
			out.wrongTarget = true
		} else {
			out.reachedAt = awaitInboundACK(ctx, d, acks)
		}

		// Always release an answered call, even on a misroute or lost ACK.
		release, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		bye, err := caller.Hangup(release, d)
		out.releaseFailed = err != nil || bye == nil || bye.StatusCode != 200
		if peer != nil {
			select {
			case <-peer.Ended:
			case <-release.Done():
				out.releaseFailed = true
			}
		}
		return out
	}
}

func awaitInboundACK(ctx context.Context, d *ua.Dialog, acks <-chan *sip.Message) time.Time {
	for {
		select {
		case <-ctx.Done():
			return time.Time{}
		case m := <-acks:
			if m.CallID() == d.CallID && m.FromTag() == d.LocalTag && m.ToTag() == d.RemoteTag {
				return time.Now()
			}
		}
	}
}
