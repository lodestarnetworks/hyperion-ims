package scscf

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// trunkManager keeps trunk registrations and OPTIONS health checks running.
type trunkManager struct {
	s       *SCSCF
	mu      sync.RWMutex
	workers map[string]*trunkWorker
	retries map[string]trunkRetry
	started bool
}

type trunkWorker struct {
	sig  string
	stop chan struct{}
}

func newTrunkManager(s *SCSCF) *trunkManager {
	return &trunkManager{s: s, workers: map[string]*trunkWorker{}}
}

func (tm *trunkManager) start() {
	tm.mu.Lock()
	tm.started = true
	tm.mu.Unlock()
	tm.reconfigure(tm.s.Cfg())
}

func signature(t config.Trunk) string {
	return fmt.Sprintf("%v|%s|%s|%s|%s|%s|%v|%d|%s", t.Enabled, t.Address, t.Transport, t.Username, t.Password, t.Realm, t.Register, t.RegExpires, t.OptionsPing)
}

func (tm *trunkManager) reconfigure(c *config.Config) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for id, retry := range tm.retries {
		if !retry.matches(c.Trunk(id)) || !time.Now().Before(retry.until) {
			delete(tm.retries, id)
		}
	}
	if !tm.started {
		return
	}
	want := map[string]config.Trunk{}
	for _, t := range c.Routing.Trunks {
		if t.Enabled && (t.Register || t.OptionsPing.Duration > 0) {
			want[t.ID] = t
		}
	}
	for id, w := range tm.workers {
		if t, ok := want[id]; !ok || signature(t) != w.sig {
			close(w.stop)
			delete(tm.workers, id)
		}
	}
	for id, t := range want {
		if _, ok := tm.workers[id]; ok {
			continue
		}
		w := &trunkWorker{sig: signature(t), stop: make(chan struct{})}
		tm.workers[id] = w
		go tm.run(t, w.stop)
	}
}

func (tm *trunkManager) stopAll() {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for id, w := range tm.workers {
		close(w.stop)
		delete(tm.workers, id)
	}
}

func (tm *trunkManager) run(t config.Trunk, stop chan struct{}) {
	s := tm.s
	nextReg := time.Now()
	nextPing := time.Now().Add(2 * time.Second)
	callID := sip.NewCallID(s.selfHostPort())
	cseq := 1
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			if t.Register {
				tm.register(t, callID, &cseq, 0)
			}
			return
		case now := <-tick.C:
			if t.Register && !now.Before(nextReg) {
				granted, err := tm.register(t, callID, &cseq, t.RegExpires)
				st := s.Routing().Trunk(t.ID)
				if err != nil {
					if st != nil {
						msg := err.Error()
						st.RegError.Store(&msg)
						if st.Registered.Swap(false) {
							s.Emit("trunk.unregistered", "scscf", t.ID, "Trunk registration lost: "+msg, nil)
						}
					}
					nextReg = now.Add(30 * time.Second)
				} else {
					if st != nil {
						st.RegError.Store(nil)
						st.RegUntil.Store(now.Add(time.Duration(granted) * time.Second).Unix())
						if !st.Registered.Swap(true) {
							s.Emit("trunk.registered", "scscf", t.ID, "Trunk "+t.Name+" registered", map[string]any{"expires": granted})
						}
					}
					nextReg = now.Add(time.Duration(granted*8/10) * time.Second)
				}
			}
			if t.OptionsPing.Duration > 0 && !now.Before(nextPing) {
				nextPing = now.Add(t.OptionsPing.Duration)
				tm.ping(t)
			}
		}
	}
}

func trunkHost(t config.Trunk) string {
	return strings.TrimPrefix(strings.TrimPrefix(t.Address, "sip:"), "sips:")
}

// trunkDomain is the host of a trunk's address as a URI writes it (an IPv6
// address in its brackets), without port or parameters: the domain of the
// From and To a carrier gets and the realm it is registered in. Cutting
// host:port at its first colon would leave "[2001" of an IPv6 address.
func trunkDomain(t config.Trunk) string {
	if u, err := sip.ParseURI("sip:" + trunkHost(t)); err == nil {
		return u.Host
	}
	host, _, _ := strings.Cut(trunkHost(t), ";")
	return host
}

func trunkURI(t config.Trunk, user string) string {
	u := "sip:"
	if user != "" {
		u += user + "@"
	}
	u += trunkHost(t)
	if tr := strings.ToLower(t.Transport); tr != "" && tr != "udp" {
		u += ";transport=" + tr
	}
	return u
}

// register sends REGISTER (answering one digest challenge) and returns the
// granted expiry.
func (tm *trunkManager) register(t config.Trunk, callID string, cseq *int, expires int) (int, error) {
	s := tm.s
	realm := t.Realm
	if realm == "" {
		realm = trunkDomain(t)
	}
	aor := "<sip:" + t.Username + "@" + realm + ">"
	l := s.Node.DefaultListener()
	if tl := s.trunkListener(&t); tl != nil {
		l = tl
	}
	if l == nil {
		return 0, fmt.Errorf("no listener")
	}
	contact := "<sip:" + t.Username + "@" + sip.HostPort(l.Host(), l.Port()) + ">"
	var challenge *sip.Message
	for attempt := 0; attempt < 2; attempt++ {
		ruri := trunkURI(t, "")
		req := proxy.NewRequest(sip.MethodRegister, ruri, aor+";tag="+sip.NewTag(), aor, callID, *cseq)
		*cseq++
		req.Headers = append(req.Headers, sip.Header{Name: sip.HdrContact, Value: contact},
			sip.Header{Name: sip.HdrExpires, Value: strconv.Itoa(expires)},
			sip.Header{Name: sip.HdrUserAgent, Value: "Hyperion IMS"})
		if challenge != nil {
			hdr, val := digestFor(challenge, &t, sip.MethodRegister, ruri)
			if hdr == "" {
				return 0, fmt.Errorf("unsupported challenge")
			}
			req.Headers = append(req.Headers, sip.Header{Name: hdr, Value: val})
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		res, err := s.Node.SendRequestVetted(ctx, req, "", 10*time.Second) // the trunk's configured address
		cancel()
		if err != nil {
			return 0, err
		}
		switch {
		case res.StatusCode/100 == 2:
			granted := expires
			if e := res.Expires(); e >= 0 {
				granted = e
			}
			for _, c := range res.Values(sip.HdrContact) {
				if a, err := sip.ParseAddr(c); err == nil && strings.Contains(a.URI.String(), t.Username) {
					if v, ok := a.Param("expires"); ok {
						if n, err := strconv.Atoi(v); err == nil {
							granted = n
						}
					}
				}
			}
			if granted <= 0 && expires > 0 {
				granted = 60
			}
			return granted, nil
		case (res.StatusCode == 401 || res.StatusCode == 407) && challenge == nil && t.Username != "":
			challenge = res
		default:
			return 0, fmt.Errorf("%d %s", res.StatusCode, res.Reason)
		}
	}
	return 0, fmt.Errorf("credentials rejected")
}

func (tm *trunkManager) ping(t config.Trunk) {
	s := tm.s
	st := s.Routing().Trunk(t.ID)
	l := s.Node.DefaultListener()
	if l == nil || st == nil {
		return
	}
	from := "<sip:ping@" + sip.HostPort(l.Host(), l.Port()) + ">;tag=" + sip.NewTag()
	req := proxy.NewRequest(sip.MethodOptions, trunkURI(t, ""), from, "<"+trunkURI(t, "")+">", sip.NewCallID(""), 1)
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	res, err := s.Node.SendRequestVetted(ctx, req, "", 5*time.Second) // the trunk's configured address
	cancel()
	st.LastPing.Store(time.Now().Unix())
	healthy := err == nil && res != nil && res.StatusCode != 503
	if healthy {
		st.PingRTT.Store(int64(time.Since(start)))
	}
	if st.Healthy.Swap(healthy) != healthy {
		state := "down"
		if healthy {
			state = "up"
		}
		s.Emit("trunk."+state, "scscf", t.ID, "Trunk "+t.Name+" is "+state, nil)
	}
}
