package tas

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Services are one subscriber's supplementary services, the settings the
// simservs document of TS 24.623 carries (and the Ut interface edits).
type Services struct {
	// OIR: off, permanent, temporary-restricted (withheld unless the caller
	// dials the CLIP prefix) or temporary-allowed (sent unless the caller
	// dials the CLIR prefix). TS 24.607.
	OIR string `json:"oir"`
	// Ut can set the temporary default while OIR is inactive. Keep this
	// preference separate from OIR, which determines privacy on calls.
	OIRInactiveRestricted bool `json:"oir_inactive_restricted,omitempty"`
	// OIROverride lets this subscriber see withheld numbers (emergency
	// services, operator lines).
	OIROverride bool `json:"oir_override"`
	// OIP off hides callers' numbers from this subscriber.
	OIP bool `json:"oip"`
	// TIR withholds this subscriber's number from callers they answer
	// (TS 24.608).
	TIR         bool `json:"tir"`
	CallWaiting bool `json:"call_waiting"` // TS 24.615
	// DND rejects every call as busy (forwarding on busy still applies).
	DND bool `json:"dnd"`

	Forwarding Forwarding  `json:"forwarding"` // TS 24.604
	Barring    Barring     `json:"barring"`    // TS 24.611
	Voicemail  VMSettings  `json:"voicemail"`
	Fax        FaxSettings `json:"fax"`

	// MCID keeps who called, withheld numbers included, for the operator
	// (malicious call identification, TS 24.616): "permanent" for every
	// call, "temporary" for the calls the subscriber marks, during the
	// call or by dialling tas.mcid_code after it.
	MCID string `json:"mcid,omitempty"`
	// CUG: the closed user groups the subscriber belongs to (TS 24.654).
	CUG CUG `json:"cug"`
	// Alerting makes this number the pilot of a flexible alerting group
	// (TS 24.239): a call to it rings the members.
	Alerting FlexAlert `json:"alerting"`
	// CRS: ringing signals (TS 24.183), as URLs sent in Alert-Info.
	CRS CRS `json:"crs"`
	// CAT is the alerting tone callers hear while this subscriber's phone
	// rings (TS 24.182): a name from tas.tones or a built-in tone.
	CAT string `json:"cat,omitempty"`
	// AOC: advice of charge on calls the subscriber makes (TS 24.647):
	// any of "s" (the rates, at the start), "d" (the cost so far, during
	// the call) and "e" (the cost, at the end).
	AOC string `json:"aoc,omitempty"`
	// CNAM shows this subscriber the names of callers (TS 24.196).
	CNAM bool `json:"cnam,omitempty"`
	// Identities are further numbers the subscriber may call as, one per
	// call (multi-identity, TS 24.174).
	Identities []string `json:"identities,omitempty"`

	Updated time.Time `json:"updated,omitempty"`
}

// Clone returns an independent profile. Keep every mutable list private
// to its owner: calls, Ut edits, replication and HSS callbacks can overlap.
func (s Services) Clone() Services {
	s.Barring.Callers = slices.Clone(s.Barring.Callers)
	s.Barring.Prefixes = slices.Clone(s.Barring.Prefixes)
	if o := s.Barring.Operator; o != nil {
		c := *o
		c.Prefixes = slices.Clone(o.Prefixes)
		s.Barring.Operator = &c
	}
	s.CUG.Groups = slices.Clone(s.CUG.Groups)
	s.Alerting.Members = slices.Clone(s.Alerting.Members)
	s.Identities = slices.Clone(s.Identities)
	return s
}

// CUG is a subscriber's closed user group data.
type CUG struct {
	Groups []CUGGroup `json:"groups,omitempty"`
	// OutgoingAccess: may call outside the groups. IncomingAccess: may be
	// called from outside them.
	OutgoingAccess bool `json:"outgoing_access,omitempty"`
	IncomingAccess bool `json:"incoming_access,omitempty"`
	// Preferential is the index of the group a call belongs to when it
	// names none (0: none, the call is an ordinary one).
	Preferential int `json:"preferential,omitempty"`
}

// CUGGroup is one group: the subscriber's own index for it and the
// interlock code that identifies it in the network.
type CUGGroup struct {
	Index          int    `json:"index"`
	Network        string `json:"network"`   // network indicator (digits)
	Interlock      int    `json:"interlock"` // binary code, 0 to 65535
	OutgoingBarred bool   `json:"outgoing_barred,omitempty"`
	IncomingBarred bool   `json:"incoming_barred,omitempty"`
}

// Active reports whether the subscriber is in any group.
func (c CUG) Active() bool { return len(c.Groups) > 0 }

// FlexAlert is a flexible alerting group.
type FlexAlert struct {
	Members []string `json:"members,omitempty"`
	// Sequential rings the members one after another, each for Seconds
	// (default 20); otherwise all at once.
	Sequential bool `json:"sequential,omitempty"`
	Seconds    int  `json:"seconds,omitempty"`
}

// CRS holds ringing signals: Outgoing is what the phones this subscriber
// calls play, Incoming what the subscriber's own phone plays.
type CRS struct {
	Outgoing string `json:"outgoing,omitempty"`
	Incoming string `json:"incoming,omitempty"`
}

// Forwarding holds communication diversion rules.
type Forwarding struct {
	// Each target is a number, a sip: URI, "voicemail", or "" for off.
	Unconditional string `json:"unconditional"`
	Busy          string `json:"busy"`
	NoAnswer      string `json:"no_answer"`
	NotReachable  string `json:"not_reachable"`
	// NoReplySeconds is how long to ring before no-answer forwarding.
	NoReplySeconds int `json:"no_reply_seconds"`
}

// Barring holds call barring rules.
type Barring struct {
	AllIncoming bool `json:"all_incoming"`
	// Anonymous rejects callers who withhold their number (ACR, TS 24.611).
	Anonymous bool `json:"anonymous"`
	// Callers lists numbers whose calls are rejected.
	Callers           []string `json:"callers"`
	AllOutgoing       bool     `json:"all_outgoing"`
	International     bool     `json:"international"`
	InternationalHome bool     `json:"international_except_home"`
	Premium           bool     `json:"premium"`
	// Prefixes bars dialled numbers starting with any of these (E.164
	// without +, or as dialled).
	Prefixes []string `json:"prefixes"`
	// Operator is barring the operator imposes (operator determined
	// barring, TS 22.041). It applies with the subscriber's own, and only
	// the management API changes it (a console save keeps it): Ut and
	// service codes set the subscriber's own barring alone (TS 24.611).
	Operator *OperatorBarring `json:"operator,omitempty"`
}

// OperatorBarring is barring imposed by the operator.
type OperatorBarring struct {
	AllIncoming       bool     `json:"all_incoming,omitempty"`
	AllOutgoing       bool     `json:"all_outgoing,omitempty"`
	International     bool     `json:"international,omitempty"`
	InternationalHome bool     `json:"international_except_home,omitempty"`
	Premium           bool     `json:"premium,omitempty"`
	Prefixes          []string `json:"prefixes,omitempty"`
	// Password is the barring password the operator issued: service codes
	// that change the subscriber's barring need it (or, when it is not
	// set, the voicemail PIN).
	Password string `json:"password,omitempty"`
}

func (o *OperatorBarring) empty() bool {
	return o == nil || !o.AllIncoming && !o.AllOutgoing && !o.International && !o.InternationalHome && !o.Premium &&
		len(o.Prefixes) == 0 && o.Password == ""
}

// Effective is the barring that applies: the subscriber's own and the
// operator's together.
func (b Barring) Effective() Barring {
	o := b.Operator
	if o == nil {
		return b
	}
	b.AllIncoming = b.AllIncoming || o.AllIncoming
	b.AllOutgoing = b.AllOutgoing || o.AllOutgoing
	b.International = b.International || o.International
	b.InternationalHome = b.InternationalHome || o.InternationalHome
	b.Premium = b.Premium || o.Premium
	b.Prefixes = append(slices.Clone(b.Prefixes), o.Prefixes...)
	return b
}

// FaxSettings are a subscriber's fax settings.
type FaxSettings struct {
	// Receive answers every call to the number as a fax (a fax number).
	Receive bool `json:"receive"`
	// Email gets each received fax as a PDF ("" none).
	Email string `json:"email,omitempty"`
}

// VMSettings are mailbox settings.
type VMSettings struct {
	// PIN is asked when the mailbox is called from another phone.
	PIN string `json:"pin,omitempty"`
}

// Defaults derives a subscriber's services from the configuration.
func Defaults(c *config.Config) Services {
	d := c.TAS.Defaults
	s := Services{OIR: "off", OIP: true, CallWaiting: config.On(d.CallWaiting)}
	s.Forwarding.NoReplySeconds = int(d.NoReply.Seconds())
	if config.On(d.Voicemail) && config.On(c.TAS.Voicemail.Enabled) {
		s.Forwarding.Busy, s.Forwarding.NoAnswer, s.Forwarding.NotReachable = "voicemail", "voicemail", "voicemail"
	}
	return s
}

// Validate checks settings coming from the console or the API.
func (s *Services) Validate() error { return s.validate(nil) }

// validate is Validate for settings that replace prev (nil: none). A
// forwarding target or flexible alerting member becomes the Request-URI of
// a forwarded INVITE, so a URI one must be plain, as the parser takes one
// from the wire (sip.PlainRequestURI): forwarding reads the URI between a
// '<' and the next '>' wherever they stand. One that prev holds already,
// stored before this rule or replicated from an older node, is taken as
// it is, before it is parsed, so it does not stop the subscriber's other
// settings from changing: older code checked alerting members by their
// prefix alone ("sip:bob@" passed), and replicated settings are not
// validated. Where it is used, one that is not plain is skipped
// (TAS.plainTarget).
func (s *Services) validate(prev *Services) error {
	plainURI := func(v string) bool {
		if _, err := sip.ParseURI(v); err != nil {
			return false
		}
		return sip.PlainRequestURI(v)
	}
	switch s.OIR {
	case "", "off", "permanent", "temporary-restricted", "temporary-allowed":
	default:
		return errors.New("oir must be off, permanent, temporary-restricted or temporary-allowed")
	}
	for _, t := range []string{s.Forwarding.Unconditional, s.Forwarding.Busy, s.Forwarding.NoAnswer, s.Forwarding.NotReachable} {
		if t == "" || t == "voicemail" || prev.hasTarget(t) {
			continue
		}
		if strings.HasPrefix(t, "sip:") || strings.HasPrefix(t, "tel:") {
			if !plainURI(t) {
				return fmt.Errorf("forwarding target %q is not a valid URI", t)
			}
			continue
		}
		if !isDialString(t) {
			return fmt.Errorf("forwarding target %q must be a number, a sip: or tel: URI, or voicemail", t)
		}
	}
	if n := s.Forwarding.NoReplySeconds; n != 0 && (n < 5 || n > 180) {
		return errors.New("no_reply_seconds must be between 5 and 180")
	}
	if e := s.Fax.Email; e != "" && (!strings.Contains(e, "@") || strings.ContainsAny(e, " \r\n<>,;")) {
		return errors.New("the fax email address is not valid")
	}
	if p := s.Voicemail.PIN; p != "" && (len(p) < 4 || len(p) > 12 || !isDigits(p)) {
		return errors.New("the voicemail PIN must be 4 to 12 digits")
	}
	for _, n := range append(append([]string{}, s.Barring.Callers...), s.Barring.Prefixes...) {
		if !isDialString(n) {
			return fmt.Errorf("%q is not a number", n)
		}
	}
	if o := s.Barring.Operator; o != nil {
		for _, n := range o.Prefixes {
			if !isDialString(n) {
				return fmt.Errorf("operator barring: %q is not a number", n)
			}
		}
		if p := o.Password; p != "" && (len(p) < 4 || len(p) > 12 || !isDigits(p)) {
			return errors.New("the barring password must be 4 to 12 digits")
		}
	}
	switch s.MCID {
	case "", "permanent", "temporary":
	default:
		return errors.New("mcid must be empty, permanent or temporary")
	}
	seen := map[int]bool{}
	for _, g := range s.CUG.Groups {
		switch {
		case g.Index < 1 || g.Index > 32767 || seen[g.Index]:
			return errors.New("closed user group indexes must be distinct, from 1 to 32767")
		case !isDigits(g.Network) || len(g.Network) > 6:
			return errors.New("a closed user group's network indicator is up to 6 digits")
		case g.Interlock < 0 || g.Interlock > 65535:
			return errors.New("a closed user group's interlock code is 0 to 65535")
		}
		seen[g.Index] = true
	}
	if s.CUG.Preferential != 0 && !seen[s.CUG.Preferential] {
		return errors.New("the preferential closed user group is not one of the groups")
	}
	if len(s.Alerting.Members) > 20 {
		return errors.New("a flexible alerting group has at most 20 members")
	}
	for _, m := range s.Alerting.Members {
		switch {
		case isDialString(m) || prev.hasTarget(m):
		case strings.HasPrefix(m, "sip:") || strings.HasPrefix(m, "tel:"):
			if !plainURI(m) {
				return fmt.Errorf("flexible alerting member %q is not a valid URI", m)
			}
		default:
			return errors.New("flexible alerting members are numbers or SIP addresses")
		}
	}
	if s.Alerting.Seconds < 0 || s.Alerting.Seconds > 180 {
		return errors.New("flexible alerting rings each member for up to 180 seconds")
	}
	for _, u := range []string{s.CRS.Outgoing, s.CRS.Incoming} {
		if u != "" && !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return errors.New("a ringing signal is an http or https address")
		}
		if strings.ContainsAny(u, "<> \"\r\n") {
			return errors.New("a ringing signal's address has characters a header cannot carry")
		}
	}
	if strings.Trim(s.AOC, "sde") != "" {
		return errors.New("aoc is any of the letters s, d and e")
	}
	if len(s.Identities) > 10 {
		return errors.New("at most 10 further identities")
	}
	for _, id := range s.Identities {
		if !isDigits(strings.TrimPrefix(id, "+")) {
			return errors.New("further identities are numbers")
		}
	}
	return nil
}

// hasTarget reports whether settings (nil: none) hold a value as a
// forwarding target or a flexible alerting member, as stored or as
// sip.PlusIdentity writes it: the console, MMI codes and Ut save
// forwarding targets that way (TAS.normalizeForwarding), so an edit of
// another setting rewrites a stored sip:447700900123@host;user=phone.
func (s *Services) hasTarget(v string) bool {
	if s == nil || v == "" {
		return false
	}
	f := s.Forwarding
	for _, held := range append([]string{f.Unconditional, f.Busy, f.NoAnswer, f.NotReachable}, s.Alerting.Members...) {
		if v == held || held != "" && v == sip.PlusIdentity(held) {
			return true
		}
	}
	return false
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isDialString(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c == '*' || c == '#' || c == '+' && i == 0) {
			return false
		}
	}
	return true
}

// Store keeps subscribers' explicit settings; everyone else has the
// defaults. Settings are keyed by subscriber (see Key).
type Store struct {
	path string
	mu   sync.RWMutex
	m    map[string]Services
	// OnSet runs after a subscriber's settings change (copy to the HSS).
	OnSet func(key string, v Services)
	// OnLocal runs after settings change here (set or reset), for
	// replication to the rest of a cluster.
	OnLocal func(key string)
}

// OpenStore loads settings from a JSON file (created on first save).
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, m: map[string]Services{}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(b, &s.m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.m == nil {
		s.m = make(map[string]Services)
	}
	return s, nil
}

// Get returns a subscriber's settings and whether they were set explicitly.
func (s *Store) Get(key string, def Services) (Services, bool) {
	s.mu.RLock()
	v, ok := s.m[key]
	s.mu.RUnlock()
	if !ok {
		return def.Clone(), false
	}
	return v.Clone(), true
}

// Set stores a subscriber's settings.
func (s *Store) Set(key string, v Services) error {
	_, err := s.update(key, Services{}, func(current *Services) error {
		*current = v
		return nil
	})
	return err
}

var errPersistServices = errors.New("could not persist service settings")

// update reads, edits and commits one profile under the same lock. The
// callback only operates on the supplied value; it must not call the store.
func (s *Store) update(key string, defaults Services, edit func(*Services) error) (Services, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	if !ok {
		v = defaults
	}
	prev := v // published profiles are immutable (replaceLocked)
	// An edit may change an element in place before validation or a
	// failed disk write. Leave both the previous value and defaults intact.
	v = v.Clone()
	if err := edit(&v); err != nil {
		return Services{}, err
	}
	if err := v.validate(&prev); err != nil {
		return Services{}, err
	}
	if v.OIR == "" {
		v.OIR = "off"
	}
	v.Updated = time.Now().UTC()
	if err := s.replaceLocked(key, &v); err != nil {
		return Services{}, err
	}
	if s.OnSet != nil {
		f, cp := s.OnSet, v.Clone()
		safe.Go(nil, "tas settings copy", func() { f(key, cp) })
	}
	if s.OnLocal != nil {
		f := s.OnLocal
		safe.Go(nil, "tas settings replication", func() { f(key) })
	}
	return v, nil
}

// replaceLocked publishes changes to readers only if the disk commit succeeds.
func (s *Store) replaceLocked(key string, v *Services) error {
	old, hadOld := s.m[key]
	if v == nil {
		delete(s.m, key)
	} else {
		// The editor may supply lists it still owns (including Set and
		// SetReplicated inputs). Published profiles are immutable.
		s.m[key] = v.Clone()
	}
	if err := s.saveLocked(); err != nil {
		if hadOld {
			s.m[key] = old
		} else {
			delete(s.m, key)
		}
		return fmt.Errorf("%w: %w", errPersistServices, err)
	}
	return nil
}

// PlusTarget writes a forwarding target's number in E.164 with its '+'
// ("07700900123" and "tel:447700900123" become "+447700900123" and
// "tel:+447700900123"); voicemail, other URIs and short codes stay.
func (n Numbering) PlusTarget(v string) string {
	switch {
	case v == "" || v == "voicemail":
		return v
	case strings.HasPrefix(v, "sip:") || strings.HasPrefix(v, "tel:"):
		return sip.PlusIdentity(v)
	}
	if e := n.E164(v); e != "" {
		return "+" + e
	}
	return v
}

// Delete returns a subscriber to the defaults.
func (s *Store) Delete(key string) error {
	s.mu.Lock()
	err := s.replaceLocked(key, nil)
	l := s.OnLocal
	s.mu.Unlock()
	if err == nil && l != nil {
		safe.Go(nil, "tas settings replication", func() { l(key) })
	}
	return err
}

// Export returns a subscriber's explicit settings.
func (s *Store) Export(key string) (Services, bool) {
	return s.Get(key, Services{})
}

// SetReplicated installs settings changed on another node.
func (s *Store) SetReplicated(key string, v Services) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replaceLocked(key, &v)
}

// DeleteReplicated resets a subscriber reset on another node.
func (s *Store) DeleteReplicated(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; !ok {
		return nil
	}
	return s.replaceLocked(key, nil)
}

// Count reports the number of subscribers with explicit settings without
// copying and sorting every subscriber identity for each status request.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.m)
}

// Keys lists the subscribers with explicit settings.
func (s *Store) Keys() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.m, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// ---------------------------------------------------------------- identities

// Numbering normalises identities to subscriber keys: E.164 numbers
// without '+' when the identity is a telephone number, the lower-cased
// SIP AOR otherwise. Every public identity of a subscriber that carries
// their number (tel:+44..., sip:+44...@domain;user=phone) maps to one key.
type Numbering struct {
	CountryCode, NationalPrefix, InternationalPrefix string
}

// NumberingOf takes the numbering plan from the configuration.
func NumberingOf(c *config.Config) Numbering {
	return Numbering{CountryCode: c.IMS.CountryCode, NationalPrefix: c.IMS.NationalPrefix, InternationalPrefix: c.IMS.InternationalPrefix}
}

// E164 normalises a dialled or presented number to E.164 without '+'
// ("" when it is a short code such as 1571 or 123).
func (n Numbering) E164(num string) string {
	num = strings.TrimSpace(num)
	switch {
	case strings.HasPrefix(num, "+"):
		num = num[1:]
	case n.InternationalPrefix != "" && strings.HasPrefix(num, n.InternationalPrefix):
		num = num[len(n.InternationalPrefix):]
	case n.NationalPrefix != "" && strings.HasPrefix(num, n.NationalPrefix) && len(num) >= 9:
		num = n.CountryCode + num[len(n.NationalPrefix):]
	case len(num) >= 10 && n.CountryCode != "" && strings.HasPrefix(num, n.CountryCode):
	default:
		return ""
	}
	if !isDigits(num) || len(num) < 7 || len(num) > 15 {
		return ""
	}
	return num
}

// Key maps an identity (URI or name-addr) to its subscriber key.
func (n Numbering) Key(identity string) string {
	identity = strings.TrimSpace(identity)
	if identity == "" {
		return ""
	}
	if a, err := sip.ParseAddr(identity); err == nil {
		identity = a.URI.String()
	}
	u, err := sip.ParseURI(identity)
	if err != nil {
		if e := n.E164(identity); e != "" {
			return e
		}
		return strings.ToLower(identity)
	}
	if num := u.Number(); num != "" && (u.UserIsPhone() || strings.HasPrefix(num, "+") || u.Scheme == "tel") {
		if e := n.E164(num); e != "" {
			return e
		}
	}
	return strings.ToLower(u.AOR())
}

// Dialled is the dialled string of a Request-URI: the number of a tel: or
// numeric sip: URI ("1571", "+447700900123"), "" otherwise.
func Dialled(ruri string) string {
	u, err := sip.ParseURI(ruri)
	if err != nil {
		return ""
	}
	return u.Number()
}
