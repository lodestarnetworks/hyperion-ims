package smsc

import (
	"regexp"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/routing"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// destination is a handset's TP-Destination-Address as the international
// number (digits without '+') the network knows its subscribers by, which
// messages are queued for and registrations wake. Handsets send a number
// as it was typed or saved: a national one ("07700 900123") with the type
// of number unknown or national, a foreign one with the international
// prefix ("0033 ..."). A number of type international is already E.164
// (TS 23.040 §9.1.2.5, TS 24.008 §10.5.4.7). Anything other than digits is
// left as it came, for the caller to refuse.
func destination(n routing.Numbers, da sms.Address) string {
	d := strings.TrimPrefix(da.Value, "+")
	if !digits(d) {
		return d
	}
	switch da.TON {
	case sms.TONUnknown:
		return n.E164(d)
	case sms.TONNational:
		// A national number comes without the national prefix (TS 24.008
		// §10.5.4.7), though many handsets send it with.
		if n.NationalPrefix != "" && strings.HasPrefix(d, n.NationalPrefix) {
			return n.E164(d)
		}
		if !n.IsShort(d) {
			return n.CountryCode + d
		}
	}
	return d
}

// fullNumber is what the routing directory looks up (routing.Classify);
// other numbers keep their prefix classification.
var fullNumber = regexp.MustCompile(`^[1-9][0-9]{6,14}$`)

// numbering is what the server knows of the network's own numbers.
type numbering struct {
	nums routing.Numbers
	// refuse: sms.queue.off_net is refuse. prefixes: routing.on_net lists
	// the network's numbers. directory: the routing directory places full
	// numbers other than those exempt matches.
	refuse, prefixes, directory bool
	exempt                      *regexp.Regexp
}

func numberingOf(c *config.Config) numbering {
	n := numbering{nums: routing.NumbersFrom(c), refuse: c.SMS.Queue.OffNet != "queue", directory: c.Routing.IMSDirectory}
	for _, p := range c.Routing.OnNet {
		n.prefixes = n.prefixes || strings.TrimPrefix(p, "+") != ""
	}
	if n.directory && c.Routing.DirectoryExempt != "" {
		n.exempt, _ = regexp.Compile(c.Routing.DirectoryExempt)
	}
	return n
}

// warnOffNet logs, at most every ten minutes, that messages are refused
// for numbers the network places elsewhere: an on_net list that misses
// some of the network's own numbers shows here.
func (s *SMSC) warnOffNet() {
	now := time.Now().UnixNano()
	if last := s.offNetWarned.Load(); now-last >= int64(10*time.Minute) && s.offNetWarned.CompareAndSwap(last, now) {
		s.Log.Warn("SMS: messages for numbers of other networks are refused (RP-Cause 1); if some are this network's, add them to routing.on_net or the routing directory, or set sms.queue.off_net: queue")
	}
}

// offNet reports whether a number belongs to another network as far as
// this one can tell, before a handset is told that its message was taken.
// The server has no way to hand messages to other networks, so a message
// queued for such a number would only be tried until it expired, while
// its sender believed it sent. The routing directory decides where there
// is one, otherwise the on-net prefixes (routing.on_net). A number nothing
// places (no prefixes and no directory, or a directory that cannot be
// read) is queued as before, and the S-CSCF and the HSS decide, as is a
// short code, which only the routes place.
func (s *SMSC) offNet(k *compiled, number string) bool {
	if !k.numbering.refuse || k.numbering.nums.IsShort(number) {
		return false
	}
	rt := s.Routing()
	if rt == nil {
		return false
	}
	switch rt.Classify(sip.MethodMessage, number) {
	case routing.Inactive:
		return true
	case routing.External:
		byDirectory := k.numbering.directory && fullNumber.MatchString(number) &&
			(k.numbering.exempt == nil || !k.numbering.exempt.MatchString(number))
		return byDirectory || k.numbering.prefixes
	}
	return false
}
