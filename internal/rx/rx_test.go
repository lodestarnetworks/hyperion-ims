package rx

import (
	"regexp"
	"testing"

	d "lodestarnetworks.co.uk/hyperion-ims/internal/diameter"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sdp"
)

const ueOffer = "v=0\r\no=- 1 1 IN IP4 198.51.100.72\r\ns=-\r\nc=IN IP4 198.51.100.72\r\nb=AS:41\r\nt=0 0\r\n" +
	"m=audio 49120 RTP/AVP 104 110\r\nb=AS:41\r\nb=RS:0\r\nb=RR:0\r\na=rtpmap:104 AMR-WB/16000\r\na=rtpmap:110 telephone-event/16000\r\na=sendrecv\r\n"

const relayAnswer = "v=0\r\no=- 2 2 IN IP4 192.0.2.3\r\ns=-\r\nc=IN IP4 192.0.2.3\r\nt=0 0\r\n" +
	"m=audio 30010 RTP/AVP 104 110\r\na=rtpmap:104 AMR-WB/16000\r\na=rtpmap:110 telephone-event/16000\r\na=sendrecv\r\n"

func media(t *testing.T) []MediaComponent {
	t.Helper()
	o, err1 := sdp.Parse([]byte(ueOffer))
	a, err2 := sdp.Parse([]byte(relayAnswer))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return MediaFromSDP(o, a, true)
}

// TestVoiceBearerRequest: what a call asks of the PCRF is what a strict
// gateway takes as a dedicated bearer. Each flow is one UDP 5-tuple with
// single ports (a traffic flow template filter), there is an uplink and a
// downlink filter, and the rates are whole kbit/s (the PCRF copies them
// into the bearer's guaranteed and maximum bit rates).
func TestVoiceBearerRequest(t *testing.T) {
	mcs := media(t)
	if len(mcs) != 1 {
		t.Fatalf("media components: %+v", mcs)
	}
	mc := mcs[0]
	if mc.Type != MediaAudio || mc.Status != FlowEnabled || mc.Number != 1 {
		t.Fatalf("component: %+v", mc)
	}
	for _, r := range []uint32{mc.MaxUL, mc.MaxDL} {
		if r < 1000 || r%1000 != 0 {
			t.Fatalf("rates %d/%d are not whole kbit/s", mc.MaxUL, mc.MaxDL)
		}
	}
	if mc.MaxDL != 41000 {
		t.Fatalf("downlink rate %d, want the handset's b=AS", mc.MaxDL)
	}
	down := regexp.MustCompile(`^permit out 17 from 192\.0\.2\.3 (\d+) to 198\.51\.100\.72 (\d+)$`)
	up := regexp.MustCompile(`^permit in 17 from 198\.51\.100\.72 (\d+) to 192\.0\.2\.3 (\d+)$`)
	if len(mc.Flows) != 2 {
		t.Fatalf("flows: %+v", mc.Flows)
	}
	for i, f := range mc.Flows {
		if len(f.Descriptions) != 2 || !down.MatchString(f.Descriptions[0]) || !up.MatchString(f.Descriptions[1]) {
			t.Fatalf("flow %d: %q", i+1, f.Descriptions)
		}
	}
	if mc.Flows[0].Descriptions[0] != "permit out 17 from 192.0.2.3 30010 to 198.51.100.72 49120" ||
		mc.Flows[1].Descriptions[0] != "permit out 17 from 192.0.2.3 30011 to 198.51.100.72 49121" || mc.Flows[1].Usage != 1 {
		t.Fatalf("RTP and RTCP flows: %+v", mc.Flows)
	}
}

// TestChargingIdentifierOptional: the charging identifier is sent only
// when the call has one to send (pcscf.rx.charging_id). The Hyperion HSS's
// PCRF copies it into its Gx rule, which the packet gateway then
// refuses (5004), so the edge proxy leaves it out.
func TestChargingIdentifierOptional(t *testing.T) {
	c := &Client{Node: d.NewNode(d.Config{OriginHost: "pcscf.test", OriginRealm: "test"}), DestRealm: "test"}
	with := c.request(&AAR{ICID: "icid-1", Media: media(t), Actions: []uint32{ActionLossOfBearer, ActionChargingCorrelation}}, "s1")
	if with.Find(d.AFChargingIdentifier) == nil {
		t.Fatal("no AF-Charging-Identifier with an ICID")
	}
	without := c.request(&AAR{Media: media(t), Actions: []uint32{ActionLossOfBearer, ActionReleaseOfBearer}}, "s2")
	if without.Find(d.AFChargingIdentifier) != nil {
		t.Fatal("AF-Charging-Identifier without an ICID")
	}
	if n := len(without.FindAll(d.MediaComponentDescription)); n != 1 {
		t.Fatalf("%d media components", n)
	}
	if n := len(without.FindAll(d.SpecificAction)); n != 2 {
		t.Fatalf("%d specific actions", n)
	}
}
