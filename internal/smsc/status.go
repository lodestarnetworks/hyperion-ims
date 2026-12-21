package smsc

import "sync"

// stats are the server's counts for the console: no numbers, no text.
type stats struct {
	mu     sync.Mutex
	counts map[string]uint64            // kind/result
	routes map[string]map[string]uint64 // route -> result
}

func (s *stats) add(kind, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts == nil {
		s.counts = map[string]uint64{}
	}
	s.counts[kind+"/"+result]++
}

func (s *stats) route(name, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.routes == nil {
		s.routes = map[string]map[string]uint64{}
	}
	if s.routes[name] == nil {
		s.routes[name] = map[string]uint64{}
	}
	s.routes[name][result]++
}

// RouteStatus is one route and what it has done.
type RouteStatus struct {
	Name     string `json:"name"`
	Action   string `json:"action"`
	To       string `json:"to,omitempty"`
	From     string `json:"from,omitempty"`
	URL      string `json:"url,omitempty"`
	Taken    uint64 `json:"taken"`
	Refused  uint64 `json:"refused"`
	Rejected uint64 `json:"rejected"`
	Dropped  uint64 `json:"dropped"`
	Failed   uint64 `json:"failed"`
}

// Status is the server's state for the console and API.
type Status struct {
	Enabled   bool              `json:"enabled"`
	Name      string            `json:"name"`
	Attach    string            `json:"attach"`
	SCSCF     string            `json:"scscf"`
	HTTP      string            `json:"http,omitempty"`
	API       bool              `json:"api"`
	Dispatch  bool              `json:"dispatch"`
	Routes    []RouteStatus     `json:"routes"`
	Queued    int               `json:"queued"`
	Sending   int               `json:"sending"`
	Delivered uint64            `json:"delivered"`
	Failed    uint64            `json:"failed"`
	Expired   uint64            `json:"expired"`
	Awaiting  int               `json:"awaiting_reports"`
	Counts    map[string]uint64 `json:"counts"`
}

// Status reports the server's routes, queue and counts.
func (s *SMSC) Status() Status {
	k := s.conf.Load()
	st := Status{Enabled: true, Name: k.cfg.Name, Attach: k.cfg.Attach, SCSCF: k.cfg.SCSCF, HTTP: k.cfg.HTTP.Listen,
		API: k.apiToken != "", Dispatch: k.cfg.Dispatch.Enabled, Counts: map[string]uint64{}}
	st.Queued, st.Sending = s.q.depth()
	st.Delivered, st.Failed, st.Expired = s.q.delivered.Load(), s.q.failed.Load(), s.q.expired.Load()
	st.Awaiting = s.corr.count()
	s.st.mu.Lock()
	for k, v := range s.st.counts {
		st.Counts[k] = v
	}
	for _, rt := range k.routes {
		r := s.st.routes[rt.Name]
		st.Routes = append(st.Routes, RouteStatus{Name: rt.Name, Action: rt.Action, To: rt.To, From: maskedPattern(rt.From), URL: rt.URL,
			Taken: r["taken"], Refused: r["refused"], Rejected: r["rejected"], Dropped: r["dropped"], Failed: r["failed"]})
	}
	s.st.mu.Unlock()
	return st
}

// maskedPattern hides the numbers in a sender pattern (a route for named
// subscribers lists them) while showing that there is one.
func maskedPattern(p string) string {
	if p == "" {
		return ""
	}
	digits := 0
	for i := 0; i < len(p); i++ {
		if p[i] >= '0' && p[i] <= '9' {
			digits++
		}
	}
	if digits >= 7 {
		return "(sender list)"
	}
	return p
}
