// Package registrar is the S-CSCF registration store (Kamailio's
// ims_usrloc_scscf): implicit registration sets, contact bindings with Path,
// reg-event subscriptions, expiry, and crash-safe snapshots so a restart does
// not force every handset to register again.
package registrar

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/ifc"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/statefile"
)

// Contact is one binding of a registered identity.
type Contact struct {
	URI       string    `json:"uri"`
	Expires   time.Time `json:"expires"`
	Q         string    `json:"q,omitempty"`
	CallID    string    `json:"call_id"`
	CSeq      uint32    `json:"cseq"`
	Path      []string  `json:"path,omitempty"`
	Params    string    `json:"params,omitempty"`
	Instance  string    `json:"instance,omitempty"`
	RegID     string    `json:"reg_id,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	Received  string    `json:"received,omitempty"`
	PCSCF     string    `json:"pcscf,omitempty"`
	Since     time.Time `json:"since"`
	// TempGRUU is the token of the binding's temporary GRUU (RFC 5627,
	// TS 24.229 §5.4.7A), kept for as long as the binding lives.
	TempGRUU string `json:"temp_gruu,omitempty"`
	// ServingProof identifies the exact in-memory P-CSCF registration
	// required for delivery to an HSS-recovered binding.
	ServingProof time.Time `json:"serving_proof,omitzero"`
}

// Priority returns the Contact q-value in thousandths (RFC 3261 §25.1).
// An omitted q means 1.0 (RFC 3841 §7.2.3). A malformed value in an
// existing binding remains reachable at the lowest preference.
func (c *Contact) Priority() int {
	if c.Q == "" {
		return 1000
	}
	whole, fraction, _ := strings.Cut(c.Q, ".")
	if (whole != "0" && whole != "1") || len(fraction) > 3 {
		return 0
	}
	n := int(whole[0]-'0') * 1000
	for i, scale := 0, 100; i < len(fraction); i, scale = i+1, scale/10 {
		d := fraction[i] - '0'
		if d > 9 {
			return 0
		}
		n += int(d) * scale
	}
	if n > 1000 {
		return 0
	}
	return n
}

// ExpiresIn returns the remaining lifetime in seconds.
func (c *Contact) ExpiresIn(now time.Time) int {
	d := int(c.Expires.Sub(now).Seconds())
	if d < 0 {
		return 0
	}
	return d
}

// Subscriber is a reg-event subscription dialog (UE, P-CSCF or AS).
type Subscriber struct {
	ID       string    `json:"id"`
	Watcher  string    `json:"watcher"`
	Target   string    `json:"target"`
	CallID   string    `json:"call_id"`
	FromTag  string    `json:"from_tag"`
	ToTag    string    `json:"to_tag"`
	Remote   string    `json:"remote"` // the subscriber's From (our To)
	Contact  string    `json:"contact"`
	RouteSet []string  `json:"route_set,omitempty"`
	CSeq     uint32    `json:"cseq"`
	Expires  time.Time `json:"expires"`
	Version  int       `json:"version"`
}

// Record is one implicit registration set.
type Record struct {
	IMPI string `json:"impi"`
	IMPU string `json:"impu"`
	// Implicit lists the set's identities as presented, global numbers
	// with their '+'; Aliases are the HSS's own spellings where they
	// differ (sip:447700900123@ims.example), which find the record too.
	Implicit    []string      `json:"implicit"`
	Aliases     []string      `json:"aliases,omitempty"`
	Barred      []string      `json:"barred,omitempty"`
	UserData    []byte        `json:"user_data,omitempty"`
	State       string        `json:"state"` // registered | unregistered
	Contacts    []*Contact    `json:"contacts"`
	CCF         []string      `json:"ccf,omitempty"`
	ECF         []string      `json:"ecf,omitempty"`
	Subscribers []*Subscriber `json:"subscribers,omitempty"`
	ThirdParty  []string      `json:"third_party,omitempty"`
	Registered  time.Time     `json:"registered"`
	Updated     time.Time     `json:"updated"`

	sub *ifc.Subscription
}

// Subscription returns the parsed service profile.
func (r *Record) Subscription() *ifc.Subscription { return r.sub }

// Clone deep-copies a record for readers.
func (r *Record) Clone() *Record {
	c := *r
	c.UserData = slices.Clone(r.UserData)
	c.CCF = slices.Clone(r.CCF)
	c.ECF = slices.Clone(r.ECF)
	c.Implicit = append([]string(nil), r.Implicit...)
	c.Aliases = append([]string(nil), r.Aliases...)
	c.Barred = append([]string(nil), r.Barred...)
	c.Contacts = make([]*Contact, len(r.Contacts))
	for i, x := range r.Contacts {
		cc := *x
		cc.Path = append([]string(nil), x.Path...)
		c.Contacts[i] = &cc
	}
	c.Subscribers = make([]*Subscriber, len(r.Subscribers))
	for i, s := range r.Subscribers {
		ss := *s
		ss.RouteSet = append([]string(nil), s.RouteSet...)
		c.Subscribers[i] = &ss
	}
	c.ThirdParty = append([]string(nil), r.ThirdParty...)
	return &c
}

// IsBarred reports whether an identity of the set is barred.
func (r *Record) IsBarred(impu string) bool {
	n := key(impu)
	for _, b := range r.Barred {
		if b == n {
			return true
		}
	}
	return false
}

// Event describes a change for notification.
type Event struct {
	Record  *Record  // copy after the change
	Contact *Contact // contact concerned (nil for whole-record events)
	Kind    string   // registered, refreshed, shortened, expired, unregistered, deactivated, rejected
}

// Store holds every registration.
type Store struct {
	withdrawals *servingWithdrawals
	// Serialize periodic and shutdown snapshots through the final rename.
	snapshotMu                 sync.Mutex
	mu                         sync.RWMutex
	byIMPU                     map[string]*Record
	byIMPI                     map[string][]*Record
	records                    map[*Record]*recordIndex
	expiry                     deadlines
	registered, contacts, subs int
	byTemp                     map[string]*Record // temporary GRUU token -> record
	OnEvent                    func(Event)
	dirty                      bool
	// changed holds the keys of records changed here since the last
	// TakeChanges (for replication); notify is signalled on each change.
	changed map[string]struct{}
	notify  chan struct{}
}

// New creates an empty store.
func New() *Store {
	return &Store{
		byIMPI: make(map[string][]*Record), records: make(map[*Record]*recordIndex),
		byIMPU: map[string]*Record{}, byTemp: map[string]*Record{},
		changed: map[string]struct{}{}, notify: make(chan struct{}, 1),
	}
}

// touchLocked notes a local change to a record.
func (s *Store) touchLocked(r *Record) {
	s.changed[key(r.IMPU)] = struct{}{}
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// key normalises an identity: its AOR, global numbers with their '+'.
func key(impu string) string { return sip.IdentityKey(impu) }

// Get returns a copy of the record serving an identity.
func (s *Store) Get(impu string) (*Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byIMPU[key(impu)]
	if !ok {
		return nil, false
	}
	return r.Clone(), true
}

// Contacts returns the live contacts in their original non-call delivery order.
func (s *Store) Contacts(impu string) ([]Contact, *Record, bool) {
	return s.sortedContacts(impu, false)
}

// InviteContacts groups numerically equivalent q-values in registration
// order. Do not change how MESSAGE and other requests reach their devices.
func (s *Store) InviteContacts(impu string) ([]Contact, *Record, bool) {
	return s.sortedContacts(impu, true)
}

func (s *Store) sortedContacts(impu string, invite bool) ([]Contact, *Record, bool) {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.byIMPU[key(impu)]
	if !ok {
		return nil, nil, false
	}
	var out []Contact
	for _, c := range r.Contacts {
		if c.Expires.After(now) {
			cc := *c
			cc.Path = slices.Clone(c.Path)
			out = append(out, cc)
		}
	}
	if invite {
		sort.SliceStable(out, func(i, j int) bool { return out[i].Priority() > out[j].Priority() })
	} else {
		sort.SliceStable(out, func(i, j int) bool { return out[i].Q > out[j].Q })
	}
	return out, r.Clone(), true
}

// Registration describes a REGISTER being saved.
type Registration struct {
	IMPI      string
	IMPU      string
	UserData  []byte
	Sub       *ifc.Subscription
	CCF, ECF  []string
	Contacts  []*Contact // with Expires already resolved; zero expiry removes
	RemoveAll bool
	// MaxContacts bounds bindings per set; the oldest are dropped (0: no limit).
	MaxContacts int
	// GRUU: the UE supports GRUUs; bindings with an instance get a
	// temporary GRUU token.
	GRUU bool
}

// ErrNoRecord is returned when an identity is not registered.
var ErrNoRecord = errors.New("registrar: not registered")

// Save applies a REGISTER: adds, refreshes or removes bindings and returns
// the resulting record. Implicitly registered identities share the record.
func (s *Store) Save(reg Registration) (*Record, []Event) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dirty = true
	r := s.byIMPU[key(reg.IMPU)]
	var events []Event
	if r == nil {
		r = &Record{IMPI: reg.IMPI, IMPU: reg.IMPU, State: "registered", Registered: now}
	}
	s.preserveLocked(r)
	if reg.Sub != nil {
		r.sub = reg.Sub
		r.UserData = slices.Clone(reg.UserData)
		r.CCF, r.ECF = slices.Clone(reg.CCF), slices.Clone(reg.ECF)
		s.indexImplicit(r, reg.Sub)
	} else if len(r.Implicit) == 0 {
		r.Implicit = []string{key(reg.IMPU)}
		s.bindLocked(key(reg.IMPU), r)
	}
	s.unindexTempLocked(r)
	r.IMPI = reg.IMPI
	r.State = "registered"
	r.Updated = now
	if reg.RemoveAll {
		for _, c := range r.Contacts {
			c.Expires = now
			events = append(events, Event{Contact: c, Kind: "unregistered"})
		}
		r.Contacts = nil
	}
	for _, incoming := range reg.Contacts {
		nc := cloneContact(incoming)
		idx := -1
		for i, c := range r.Contacts {
			if sameBinding(c, nc) {
				idx = i
				break
			}
		}
		switch {
		case !nc.Expires.After(now):
			if idx >= 0 {
				old := r.Contacts[idx]
				old.Expires = now
				r.Contacts = append(r.Contacts[:idx], r.Contacts[idx+1:]...)
				events = append(events, Event{Contact: old, Kind: "unregistered"})
			}
		case idx >= 0:
			old := r.Contacts[idx]
			kind := "refreshed"
			if nc.Expires.Before(old.Expires) {
				kind = "shortened"
			}
			nc.Since = old.Since
			if nc.TempGRUU == "" {
				nc.TempGRUU = old.TempGRUU
			}
			r.Contacts[idx] = nc
			events = append(events, Event{Contact: nc, Kind: kind})
		default:
			nc.Since = now
			r.Contacts = append(r.Contacts, nc)
			events = append(events, Event{Contact: nc, Kind: "registered"})
		}
	}
	for _, c := range r.Contacts {
		if reg.GRUU && c.Instance != "" && c.TempGRUU == "" {
			c.TempGRUU = newToken()
		}
	}
	if reg.MaxContacts > 0 && len(r.Contacts) > reg.MaxContacts {
		sort.SliceStable(r.Contacts, func(i, j int) bool { return r.Contacts[i].Since.Before(r.Contacts[j].Since) })
		for _, old := range r.Contacts[:len(r.Contacts)-reg.MaxContacts] {
			old.Expires = now
			events = append(events, Event{Contact: old, Kind: "rejected"})
		}
		r.Contacts = append([]*Contact(nil), r.Contacts[len(r.Contacts)-reg.MaxContacts:]...)
	}
	cp := r.Clone()
	for i := range events {
		events[i].Record = cp
		// Removed contacts no longer belong to the store. For live ones,
		// use the detached copy already made for the event's record.
		if j := slices.Index(r.Contacts, events[i].Contact); j >= 0 {
			events[i].Contact = cp.Contacts[j]
		}
	}
	if len(r.Contacts) == 0 {
		s.dropLocked(r)
		cp.State = "terminated"
	} else {
		s.reindexLocked(r)
		s.indexTempLocked(r)
	}
	s.touchLocked(r)
	return cp, events
}

func cloneContact(c *Contact) *Contact {
	cc := *c
	cc.Path = slices.Clone(c.Path)
	return &cc
}

// Binding returns the record's binding that c would refresh or remove
// (sameBinding), or nil.
func (r *Record) Binding(c *Contact) *Contact {
	for _, x := range r.Contacts {
		if sameBinding(x, c) {
			return x
		}
	}
	return nil
}

// sameBinding matches bindings per RFC 5626 (instance + reg-id) or by URI.
func sameBinding(a, b *Contact) bool {
	if a.Instance != "" && b.Instance != "" {
		return a.Instance == b.Instance && a.RegID == b.RegID
	}
	return strings.EqualFold(a.URI, b.URI)
}

func (s *Store) indexImplicit(r *Record, sub *ifc.Subscription) {
	p := sub.ProfileFor(r.IMPU)
	var ids []ifc.PublicIdentity
	if p != nil {
		ids = p.Identities
	} else {
		ids = sub.AllIdentities()
	}
	for _, k := range append(append([]string(nil), r.Implicit...), r.Aliases...) {
		if s.byIMPU[k] == r {
			delete(s.byIMPU, k)
		}
	}
	r.Implicit, r.Aliases, r.Barred = nil, nil, nil
	seen := map[string]bool{}
	add := func(impu string, barred bool) {
		k := key(impu)
		if seen[k] {
			return
		}
		seen[k] = true
		r.Implicit = append(r.Implicit, k)
		if barred {
			r.Barred = append(r.Barred, k)
		}
		s.bindLocked(k, r)
	}
	alias := func(impu string, barred bool) {
		k := key(impu)
		if seen[k] {
			return
		}
		seen[k] = true
		r.Aliases = append(r.Aliases, k)
		if barred {
			r.Barred = append(r.Barred, k)
		}
		s.bindLocked(k, r)
	}
	// The registered IMPU may itself be barred (the IMSI-derived temporary
	// identity, TS 23.003 §13.4B): take its flag from the profile.
	selfBarred := false
	if id := sub.Identity(r.IMPU); id != nil {
		selfBarred = id.Barred
	}
	// Global numbers are presented with their '+'; the HSS's spelling
	// stays an alias.
	uris := []string{r.IMPU}
	barred := []bool{selfBarred}
	for _, id := range ids {
		uris = append(uris, id.URI)
		barred = append(barred, id.Barred)
	}
	plus := sip.PlusIdentities(uris)
	for i := range uris {
		add(plus[i], barred[i])
	}
	for i := range uris {
		if key(uris[i]) != key(plus[i]) {
			alias(uris[i], barred[i])
		}
	}
	// A registered sip:+number;user=phone identity is reachable as its tel:
	// equivalent too.
	for _, id := range append([]string(nil), r.Implicit...) {
		if u, err := sip.ParseURI(id); err == nil && u.IsSIP() && strings.HasPrefix(u.User, "+") {
			add("tel:"+u.User, false)
		}
	}
}

// ByTempGRUU finds the record and binding a temporary GRUU token was
// given to.
func (s *Store) ByTempGRUU(token string) (*Record, Contact, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r := s.byTemp[token]
	if r == nil {
		return nil, Contact{}, false
	}
	now := time.Now()
	for _, c := range r.Contacts {
		if c.TempGRUU == token && c.Expires.After(now) {
			return r.Clone(), *cloneContact(c), true
		}
	}
	return nil, Contact{}, false
}

func newToken() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) dropLocked(r *Record) {
	if s.withdrawals != nil {
		s.withdrawals.mark(privateKey(r.IMPI))
		for _, id := range r.Implicit {
			s.withdrawals.mark(id)
		}
	}
	s.unindexLocked(r)
	s.unindexTempLocked(r)
	for _, k := range append(append([]string(nil), r.Implicit...), r.Aliases...) {
		if s.byIMPU[k] == r {
			delete(s.byIMPU, k)
		}
	}
	if s.byIMPU[key(r.IMPU)] == r {
		delete(s.byIMPU, key(r.IMPU))
	}
}

// SetUnregistered keeps a record for terminating services to an
// unregistered user (SAR UNREGISTERED_USER).
func (s *Store) SetUnregistered(impu, impi string, data []byte, sub *ifc.Subscription) *Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byIMPU[key(impu)]; ok {
		return r.Clone()
	}
	r := &Record{IMPI: impi, IMPU: impu, State: "unregistered", UserData: slices.Clone(data), sub: sub, Registered: time.Now(), Updated: time.Now()}
	if sub != nil {
		s.indexImplicit(r, sub)
	} else {
		r.Implicit = []string{key(impu)}
		s.bindLocked(key(impu), r)
	}
	s.reindexLocked(r)
	s.dirty = true
	s.touchLocked(r)
	return r.Clone()
}

// UnregisterForRestoration applies a successful Cx UNREGISTERED_USER without
// clearing a newer registration that arrived while the request was outstanding.
func (s *Store) UnregisterForRestoration(expected *Record) (*Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byIMPU[key(expected.IMPU)]
	if r == nil || r.State != "registered" || r.IMPI != expected.IMPI || !r.Updated.Equal(expected.Updated) {
		return nil, false
	}
	s.preserveLocked(r)
	old := r.Clone()
	s.unindexTempLocked(r)
	r.Contacts = nil
	r.Subscribers = nil
	r.State = "unregistered"
	s.reindexLocked(r)
	r.Updated = time.Now()
	s.dirty = true
	s.touchLocked(r)
	return old, true
}

// Remove deletes a whole record (administrative or network initiated
// deregistration) and returns it.
func (s *Store) Remove(impu string) (*Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.withdrawals.mark(key(impu))
	r, ok := s.byIMPU[key(impu)]
	if !ok {
		return nil, false
	}
	s.dropLocked(r)
	s.dirty = true
	s.touchLocked(r)
	cp := r.Clone()
	cp.State = "terminated"
	return cp, true
}

// RemoveByIMPI deletes every record of a private identity.
func (s *Store) RemoveByIMPI(impi string) []*Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.withdrawals.mark(privateKey(impi))
	var out []*Record
	p := privateKey(impi)
	rs := s.byIMPI[p]
	delete(s.byIMPI, p)
	for _, r := range rs {
		s.dropLocked(r)
		s.touchLocked(r)
		cp := r.Clone()
		cp.State = "terminated"
		out = append(out, cp)
	}
	if len(out) > 0 {
		s.dirty = true
	}
	return out
}

// UpdateProfile replaces the service profile (Push-Profile).
func (s *Store) UpdateProfile(impi string, data []byte, sub *ifc.Subscription) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range slices.Clone(s.byIMPI[privateKey(impi)]) {
		if s.records[r] == nil {
			continue
		}
		s.preserveLocked(r)
		r.UserData, r.sub = slices.Clone(data), sub
		s.indexImplicit(r, sub)
		s.touchLocked(r)
		n++
	}
	s.dirty = s.dirty || n > 0
	return n
}

// AddThirdParty records an AS that accepted third-party registration.
func (s *Store) AddThirdParty(impu, as string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.byIMPU[key(impu)]; ok {
		for _, x := range r.ThirdParty {
			if x == as {
				return
			}
		}
		s.preserveLocked(r)
		r.ThirdParty = append(r.ThirdParty, as)
		s.dirty = true
		s.touchLocked(r)
	}
}

// ---------------------------------------------------------------- reg-event subscriptions

// Subscribe adds or refreshes a reg-event subscription. A zero expiry
// removes it. It returns the subscriber state to notify.
func (s *Store) Subscribe(impu string, sub *Subscriber) (*Subscriber, *Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byIMPU[key(impu)]
	if !ok {
		return nil, nil, ErrNoRecord
	}
	s.preserveLocked(r)
	s.dirty = true
	s.touchLocked(r)
	defer s.reindexLocked(r)
	for i, x := range r.Subscribers {
		if x.CallID == sub.CallID && x.FromTag == sub.FromTag {
			x.Expires = sub.Expires
			x.Contact = sub.Contact
			if !sub.Expires.After(time.Now()) {
				r.Subscribers = append(r.Subscribers[:i], r.Subscribers[i+1:]...)
			}
			cp := *x
			cp.RouteSet = slices.Clone(x.RouteSet)
			return &cp, r.Clone(), nil
		}
	}
	if sub.ID == "" {
		sub.ID = sip.NewTag()
	}
	if sub.Expires.After(time.Now()) {
		own := *sub
		own.RouteSet = slices.Clone(sub.RouteSet)
		r.Subscribers = append(r.Subscribers, &own)
	}
	cp := *sub
	cp.RouteSet = slices.Clone(sub.RouteSet)
	return &cp, r.Clone(), nil
}

// NextNotify increments and returns the CSeq and document version for a
// NOTIFY to a subscriber.
func (s *Store) NextNotify(impu, subID string) (uint32, int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.byIMPU[key(impu)]
	if !ok {
		return 0, 0, false
	}
	for _, x := range r.Subscribers {
		if x.ID == subID {
			s.preserveLocked(r)
			x.CSeq++
			v := x.Version
			x.Version++
			s.dirty = true
			s.touchLocked(r)
			return x.CSeq, v, true
		}
	}
	return 0, 0, false
}

// ---------------------------------------------------------------- expiry

// Expire removes bindings and subscriptions whose time has passed and
// returns events describing each expired binding (the record copy shows the
// state after expiry).
func (s *Store) Expire(now time.Time) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	var events []Event
	for len(s.expiry) > 0 && !s.expiry[0].due.After(now) {
		r := s.expiry[0].record
		s.preserveLocked(r)
		s.dirty = true
		s.unindexTempLocked(r)
		var expired []*Contact
		r.Contacts = slices.DeleteFunc(r.Contacts, func(c *Contact) bool {
			if c.Expires.After(now) {
				return false
			}
			expired = append(expired, c)
			return true
		})
		r.Subscribers = slices.DeleteFunc(r.Subscribers, func(x *Subscriber) bool { return !x.Expires.After(now) })
		s.indexTempLocked(r)
		if len(expired) == 0 {
			s.reindexLocked(r)
			continue
		}
		cp := r.Clone()
		for _, c := range expired {
			events = append(events, Event{Record: cp, Contact: c, Kind: "expired"})
		}
		if len(r.Contacts) == 0 && r.State == "registered" {
			s.dropLocked(r)
			cp.State = "terminated"
		} else {
			s.reindexLocked(r)
		}
	}
	return events
}

// ---------------------------------------------------------------- listing

// Summary is a registration overview for the console.
type Summary struct {
	IMPI        string    `json:"impi"`
	IMPU        string    `json:"impu"`
	Implicit    []string  `json:"implicit"`
	State       string    `json:"state"`
	Contacts    int       `json:"contacts"`
	Expires     int       `json:"expires"`
	UserAgent   string    `json:"user_agent"`
	PCSCF       string    `json:"pcscf"`
	Registered  time.Time `json:"registered"`
	Subscribers int       `json:"subscribers"`
}

// List returns records matching a substring filter.
func (s *Store) List(filter string, limit int) ([]Summary, int) {
	now := time.Now()
	filter = strings.ToLower(filter)
	s.mu.RLock()
	var out []Summary
	total := 0
	for r := range s.records {
		if filter != "" && !strings.Contains(strings.ToLower(r.IMPI+" "+strings.Join(r.Implicit, " ")), filter) {
			continue
		}
		total++
		sm := Summary{IMPI: r.IMPI, IMPU: r.IMPU, Implicit: slices.Clone(r.Implicit), State: r.State, Contacts: len(r.Contacts),
			Registered: r.Registered, Subscribers: len(r.Subscribers)}
		for _, c := range r.Contacts {
			if e := c.ExpiresIn(now); e > sm.Expires {
				sm.Expires = e
			}
			if sm.UserAgent == "" {
				sm.UserAgent = c.UserAgent
			}
			if sm.PCSCF == "" {
				sm.PCSCF = c.PCSCF
			}
		}
		out = append(out, sm)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Registered.After(out[j].Registered) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total
}

// Counts returns registered records, contacts and subscriptions.
func (s *Store) Counts() (records, contacts, subs int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.registered, s.contacts, s.subs
}

// ---------------------------------------------------------------- persistence

type snapshot struct {
	Version int       `json:"version"`
	Saved   time.Time `json:"saved"`
	Records []*Record `json:"records"`
}

// SaveFile writes a snapshot atomically when something changed (or force).
func (s *Store) SaveFile(path string, force bool) (err error) {
	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()
	s.mu.Lock()
	if !s.dirty && !force {
		s.mu.Unlock()
		return nil
	}
	saved := time.Now().UTC()
	pinned := make([]*recordIndex, 0, len(s.records))
	for _, e := range s.records {
		e.pinned = true
		pinned = append(pinned, e)
	}
	s.dirty = false
	s.mu.Unlock()
	// Clone one batch per lock hold so readers and arriving REGISTERs
	// can progress during a large snapshot. See preserveLocked.
	snap := snapshot{Version: 1, Saved: saved, Records: make([]*Record, len(pinned))}
	for start := 0; start < len(pinned); start += 128 {
		s.mu.Lock()
		for i, e := range pinned[start:min(start+128, len(pinned))] {
			if e.pinned {
				snap.Records[start+i] = e.record.Clone()
				e.pinned = false
			} else {
				snap.Records[start+i] = e.before
				e.before = nil
			}
		}
		s.mu.Unlock()
	}
	// A failed snapshot must be retried even if no new REGISTER arrives.
	defer func() {
		if err != nil {
			s.mu.Lock()
			s.dirty = true
			s.mu.Unlock()
		}
	}()
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	return statefile.Replace(path, b)
}

// LoadFile restores a snapshot, dropping bindings that expired meanwhile.
func (s *Store) LoadFile(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var snap snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return 0, err
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range snap.Records {
		if r == nil {
			continue
		}
		r.Subscribers = slices.DeleteFunc(r.Subscribers, func(x *Subscriber) bool { return x == nil || !x.Expires.After(now) })
		live := r.Contacts[:0]
		for _, c := range r.Contacts {
			if c != nil && c.Expires.After(now) {
				live = append(live, c)
			}
		}
		r.Contacts = live
		if r.State == "registered" && len(live) == 0 {
			continue
		}
		if len(r.UserData) > 0 {
			if sub, err := ifc.Parse(r.UserData); err == nil {
				r.sub = sub
			}
		}
		if r.sub != nil {
			// Rebuild the implicit set and barring from the profile, so
			// snapshots from older versions are corrected on load.
			s.indexImplicit(r, r.sub)
		} else {
			for _, k := range r.Implicit {
				s.bindLocked(k, r)
			}
			for _, k := range r.Aliases {
				s.bindLocked(k, r)
			}
		}
		s.bindLocked(key(r.IMPU), r)
		s.indexTempLocked(r)
		s.reindexLocked(r)
		n++
	}
	return n, nil
}

// ByIMPI lists the public identities (implicit sets) registered for a
// private identity.
func (s *Store) ByIMPI(impi string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	for _, r := range s.byIMPI[privateKey(impi)] {
		for _, id := range append([]string{r.IMPU}, r.Implicit...) {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}
