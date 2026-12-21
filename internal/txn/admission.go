package txn

import (
	"errors"
	"strings"
	"sync/atomic"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Limits apply to ordinary work. Use separate budgets for retained state
// (including completed UDP transactions) and for running request handlers.
// Co-located forwarding, dialog signalling, and emergency calls can each
// borrow from an independent reserve once the normal budget is exhausted.
type Limits struct {
	Handlers, Server, Client int64
	EmergencyNumbers         []string
	Callback                 func(string) bool
}

var ErrCapacity = errors.New("transaction capacity exhausted")
var ErrDuplicate = errors.New("client transaction already present")

const (
	ordinary = iota
	local
	dialog
	emergency
	classes
)

type bucket struct {
	used atomic.Int64
	_    [56]byte
}
type budget struct {
	live    [classes]bucket
	refused [classes]atomic.Uint64
}
type admission struct {
	limits                   atomic.Pointer[Limits]
	server, client, handlers budget
}

// SetLimits keeps accounting intact across reload. Reducing the limits
// does not abort work already admitted. The classifier must not block.
func (l *Layer) SetLimits(v Limits) {
	if v.Handlers <= 0 {
		v.Handlers = 8192
	}
	if v.Server <= 0 {
		v.Server = 131072
	}
	if v.Client <= 0 {
		v.Client = 131072
	}
	if len(v.EmergencyNumbers) == 0 {
		v.EmergencyNumbers = []string{"999", "112", "911"}
	}
	v.EmergencyNumbers = append([]string(nil), v.EmergencyNumbers...)
	l.gate.limits.Store(&v)
}
func (a *Limits) reserve(m *sip.Message, loop bool) int {
	switch m.Method {
	case sip.MethodCancel, sip.MethodBye, sip.MethodPrack, sip.MethodAck:
		return dialog
	case sip.MethodInvite:
		if m.EmergencyRoute {
			return emergency
		}
		u, err := sip.ParseURI(m.RequestURI)
		if err == nil {
			if u.Scheme == "urn" && (strings.EqualFold(u.Opaque, "service:sos") || strings.HasPrefix(strings.ToLower(u.Opaque), "service:sos.")) {
				return emergency
			}
			n := strings.TrimPrefix(u.Number(), "+")
			if n != "" {
				for _, v := range a.EmergencyNumbers {
					if n == v {
						return emergency
					}
				}
				if a.Callback != nil && a.Callback(n) {
					return emergency
				}
			}
		}
	}
	if m.ToTag() != "" && m.Method != sip.MethodRegister {
		return dialog
	}
	if loop {
		return local
	}
	return ordinary
}

func capacity(limit int64, class int) int64 {
	switch class {
	case local, dialog:
		return (limit + 7) / 8
	case emergency:
		return (limit + 31) / 32
	}
	return limit
}
func (b *bucket) try(limit int64) bool {
	for {
		n := b.used.Load()
		if n >= limit {
			return false
		}
		if b.used.CompareAndSwap(n, n+1) {
			return true
		}
	}
}
func (b *bucket) release() { b.used.Add(-1) }

func (b *budget) acquire(a *Limits, size int64, m *sip.Message, loop bool) *bucket {
	if b.live[ordinary].try(size) {
		return &b.live[ordinary]
	}
	class := a.reserve(m, loop)
	if class != ordinary && b.live[class].try(capacity(size, class)) {
		return &b.live[class]
	}
	b.refused[class].Add(1)
	return nil
}

// Usage is one aggregate resource gauge and rejection counter, never
// labelled by an address, identity, method or user-supplied field.
type Usage struct {
	Resource, Class string
	Used, Max       int64
	Refused         uint64
}

func (l *Layer) Usage() []Usage {
	a := l.gate.limits.Load()
	out := make([]Usage, 0, 3*classes)
	add := func(k string, b *budget, limit int64) {
		for i, name := range [...]string{"ordinary", "local", "dialog", "emergency"} {
			out = append(out, Usage{k, name, b.live[i].used.Load(), capacity(limit, i), b.refused[i].Load()})
		}
	}
	add("handlers", &l.gate.handlers, a.Handlers)
	add("server", &l.gate.server, a.Server)
	add("client", &l.gate.client, a.Client)
	return out
}

func (l *Layer) acceptServer(key string, m *sip.Message) (*ServerTx, bool) {
	return l.srv.getOrPut(key, func() *ServerTx {
		a := l.gate.limits.Load()
		loop := m.Recv != nil && m.Recv.Loopback
		slot := l.gate.server.acquire(a, a.Server, m, loop)
		if slot == nil {
			return nil
		}
		var work *bucket
		if m.Method != sip.MethodCancel {
			work = l.gate.handlers.acquire(a, a.Handlers, m, loop)
			if work == nil {
				slot.release()
				return nil
			}
		}
		st := l.newServerTx(key, m)
		st.slot, st.work = slot, work
		return st
	})
}
func (ct *ClientTx) remove() {
	if ct.l.cli.del(ct.key, ct) {
		ct.slot.release()
	}
}
