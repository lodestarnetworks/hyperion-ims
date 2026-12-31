package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

type timedCaller struct {
	setup, release context.Context
	byeAt          time.Time
	early          bool
}

func (c *timedCaller) Call(ctx context.Context, _ string) (*ua.Dialog, *sip.Message, error) {
	c.setup = ctx
	time.Sleep(time.Second)
	d := &ua.Dialog{Ended: make(chan struct{})}
	if c.early {
		close(d.Ended)
	}
	return d, nil, nil
}

func (c *timedCaller) Hangup(ctx context.Context, _ *ua.Dialog) (*sip.Message, error) {
	c.byeAt, c.release = time.Now(), ctx
	time.Sleep(time.Second)
	return &sip.Message{StatusCode: 200}, ctx.Err()
}

func TestLoadCallReleaseAfterLongHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		c := &timedCaller{}
		setup, err := placeLoadCall(c, "sip:fixture", 120*time.Second)
		if err != nil || setup != time.Second || c.byeAt.Sub(start) != 121*time.Second {
			t.Fatalf("setup %v, BYE at %v, error %v", setup, c.byeAt.Sub(start), err)
		}
		for ctx, origin := range map[context.Context]time.Time{c.setup: start, c.release: c.byeAt} {
			if deadline, ok := ctx.Deadline(); !ok || deadline.Sub(origin) != 30*time.Second || ctx.Err() == nil {
				t.Fatalf("expected independent, bounded and released context, deadline %v from %v", deadline, origin)
			}
		}
	})
}

func TestLoadCallEarlyDisconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &timedCaller{early: true}
		setup, err := placeLoadCall(c, "sip:fixture", 120*time.Second)
		if err == nil || setup != time.Second || c.release != nil {
			t.Fatalf("expected early failure without a second BYE, setup %v, err %v", setup, err)
		}
	})
}
