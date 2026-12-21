package tas

import (
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

func TestUnrecognisedNumber(t *testing.T) {
	const domestic = "UK destination or complete relay number required"
	for _, tt := range []struct {
		status                 int
		reason, cause, dialled string
		want                   bool
	}{
		{404, "Not Found", "", "02079460000", true},
		{604, "Does Not Exist Anywhere", "", "02079460000", true},
		{404, "Not Found", "Q.850;cause=1", "02079460000", true},
		{404, "Not Found", "SIP;cause=404, Q.850;cause=2", "02079460000", false},
		{404, "Not Found", "q.850; text=\"route, missing\"; cause=3", "02079460000", false},
		{404, "Not Found", "Q.850;cause=1, Q.850;cause=26", "02079460000", false},
		{404, "Not Found", "SIP;cause=486", "02079460000", false},
		{404, "No Route to Destination", "", "02079460000", false},
		{484, domestic, "", "01632960", true},
		{484, domestic, "", "+441632960", true},
		{484, domestic, "", "1800101234", false},
		{484, domestic, "", "0035312345678", false},
		{484, domestic, "", "+35312345678", false},
		{484, "Address Incomplete", "", "02079460000", false},
		{484, "Address Incomplete", "Q.850;cause=1", "02079460000", true},
		{484, domestic, "Q.850;cause=28", "02079460000", false},
	} {
		m := &sip.Message{StatusCode: tt.status, Reason: tt.reason}
		if tt.cause != "" {
			m.Add(sip.HdrReason, tt.cause)
		}
		if got := unrecognisedNumber(m, tt.dialled); got != tt.want {
			t.Errorf("%+v got %v", tt, got)
		}
	}
	for _, status := range []int{180, 200, 302, 380, 401, 402, 403, 407, 408, 410, 480, 481, 486, 487, 488, 500, 502, 503, 504, 600, 603} {
		m := &sip.Message{StatusCode: status}
		m.Add(sip.HdrReason, "Q.850;cause=1")
		if unrecognisedNumber(m, "02079460000") {
			t.Errorf("overrode status %d", status)
		}
	}
}
