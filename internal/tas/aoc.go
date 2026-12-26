package tas

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Advice of charge (TS 24.647) for the calls a subscriber makes: the rates
// when the call is answered (AOC-S), the cost so far at intervals (AOC-D)
// and the cost when it ends (AOC-E). The phone says it can show them by
// accepting the XML in its INVITE; the figures come from tas.aoc, a
// tariff by number prefix. They are advice: charging itself is Ro, Rf or
// the rating program.

const (
	aocType = "application/vnd.etsi.aoc+xml"
	aocNS   = "http://uri.etsi.org/ngn/params/xml/simservs/aoc"
)

type aocCall struct {
	modes    string
	rate     config.AOCRate
	currency string
	answered time.Time
	stop     chan struct{}
	once     sync.Once
}

func (a *aocCall) end() { a.once.Do(func() { close(a.stop) }) }

// cost is the advised cost after d: the set-up charge and the time,
// by the second.
func (a *aocCall) cost(d time.Duration) float64 {
	return a.rate.Setup + a.rate.PerMinute*d.Seconds()/60
}

type aocTable struct {
	mu sync.Mutex
	m  map[string]*aocCall // Call-ID
}

func (t *aocTable) put(id string, a *aocCall) {
	t.mu.Lock()
	if t.m == nil {
		t.m = map[string]*aocCall{}
	}
	t.m[id] = a
	t.mu.Unlock()
}

func (t *aocTable) take(id string) *aocCall {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.m[id]
	delete(t.m, id)
	return a
}

// aocRate finds the tariff for a number (E.164 without '+'): the longest
// prefix that matches.
func (t *TAS) aocRate(number string) (config.AOCRate, bool) {
	var best config.AOCRate
	found := false
	for _, r := range t.Cfg().TAS.AOC.Rates {
		if strings.HasPrefix(number, r.Prefix) && (!found || len(r.Prefix) > len(best.Prefix)) {
			best, found = r, true
		}
	}
	return best, found
}

func money(v float64) string { return fmt.Sprintf("%.2f", v) }

func aocDoc(inner string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + `<aoc xmlns="` + aocNS + `">` + inner + `</aoc>`)
}

func (a *aocCall) recorded(d time.Duration) string {
	return `<recorded-charges><recorded-currency-units><currency-id>` + a.currency + `</currency-id><currency-amount>` +
		money(a.cost(d)) + `</currency-amount></recorded-currency-units></recorded-charges>`
}

func (a *aocCall) docS() []byte {
	flat := ""
	if a.rate.Setup > 0 {
		flat = `<flat-rate><currency-id>` + a.currency + `</currency-id><currency-amount>` + money(a.rate.Setup) + `</currency-amount></flat-rate>`
	}
	return aocDoc(`<aoc-s><charged-items><basic><price-time><currency-id>` + a.currency + `</currency-id><currency-amount>` +
		money(a.rate.PerMinute) + `</currency-amount><length-time-unit><time-unit>1</time-unit><scale>minute</scale></length-time-unit>` +
		`<charging-type>continuous</charging-type></price-time>` + flat + `</basic></charged-items></aoc-s>`)
}

func (a *aocCall) docD(d time.Duration) []byte {
	return aocDoc(`<aoc-d><charging-info>subtotal</charging-info>` + a.recorded(d) + `<billing-id>normal-charging</billing-id></aoc-d>`)
}

func (a *aocCall) docE(d time.Duration) []byte {
	return aocDoc(`<aoc-e>` + a.recorded(d) + `<billing-id>normal-charging</billing-id></aoc-e>`)
}

// aocStart arms advice of charge for a call the subscriber is making to
// number. Install it before the call is handed on.
func (t *TAS) aocStart(r *proxy.Request, s served, svc Services, number string) {
	if svc.AOC == "" || r.In.Method != sip.MethodInvite {
		return
	}
	accepts := false
	for _, v := range r.In.Values(sip.HdrAccept) {
		accepts = accepts || strings.Contains(strings.ToLower(v), aocType)
	}
	rate, ok := t.aocRate(number)
	if !accepts || !ok {
		return
	}
	cfg := t.Cfg().TAS.AOC
	cur := cfg.Currency
	if cur == "" {
		cur = "GBP"
	}
	a := &aocCall{modes: svc.AOC, rate: rate, currency: cur, stop: make(chan struct{})}
	callID, hop := r.In.CallID(), hopName(s)
	prev := r.OnReply
	started := false
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 && !started {
			started = true
			a.answered = time.Now()
			t.aoc.put(callID, a)
			if pc := t.proxied.get(callID + "|" + hop); pc != nil {
				key := callID + "|" + hop
				safe.Go(t.Log, "tas advice of charge", func() { t.aocRun(a, pc, key) })
			}
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
}

// aocRun tells the caller the rates, then the cost so far at intervals,
// until the call ends.
func (t *TAS) aocRun(a *aocCall, pc *proxiedCall, key string) {
	send := func(body []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		t.Node.RequestTo(ctx, pc.pd, true, sip.MethodInfo, aocType, body, 5*time.Second)
	}
	if strings.Contains(a.modes, "s") {
		send(a.docS())
	}
	if !strings.Contains(a.modes, "d") {
		return
	}
	every := t.Cfg().TAS.AOC.Interval.Duration
	if every <= 0 {
		every = 30 * time.Second
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-a.stop:
			return
		case <-t.stop:
			return
		case <-tick.C:
		}
		if t.proxied.get(key) != pc {
			a.end() // the call ended without a BYE through here
			return
		}
		send(a.docD(time.Since(a.answered)))
	}
}

// aocEnd puts the cost of the call into its BYE: in the BYE itself when
// the other party hangs up, in the answer to it when the caller does.
func (t *TAS) aocEnd(r *proxy.Request, pc *proxiedCall) {
	a := t.aoc.take(r.In.CallID())
	if a == nil {
		return
	}
	a.end()
	if !strings.Contains(a.modes, "e") || pc == nil {
		return
	}
	body := a.docE(time.Since(a.answered))
	if r.In.FromTag() != tagOf(pc.pd.Caller.To) {
		r.Out.SetBody(aocType, body) // from the called party, on its way to the caller
		return
	}
	prev := r.OnReply
	r.OnReply = func(b *proxy.Branch, resp *sip.Message) bool {
		if resp.StatusCode/100 == 2 {
			resp.SetBody(aocType, body)
		}
		if prev != nil {
			return prev(b, resp)
		}
		return true
	}
}
