package app

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
)

func TestMediaPoolMetrics(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	r, err := media.NewRelay([]media.Interface{
		{Name: "private-default", Bind: ip},
		{Name: "private-b", Bind: ip, PortMin: 45000, PortMax: 45003},
		{Name: "private-a", Bind: ip, PortMin: 45000, PortMax: 45003},
	}, 46000, 46009, time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d := media.SDP{Key: "private-key", CallID: "private-call", FromCaller: true, CallerIface: "private-a", CalleeIface: "private-b", Body: []byte("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 25500 RTP/AVP 0\r\n")}
	if _, err := r.Offer(ctx, d); err != nil {
		t.Fatal(err)
	}
	defer r.Delete(ctx, d.Key)
	var out strings.Builder
	writeMediaMetrics(&out, r)
	const want = `# TYPE ims_media_relay_sessions gauge
ims_media_relay_sessions 1
# TYPE ims_media_relay_port_pairs gauge
ims_media_relay_port_pairs{state="free"} 5
ims_media_relay_port_pairs{state="all"} 7
# HELP ims_media_relay_pool_pairs RTP and RTCP port pairs by allocator pool, dedicated pools in ascending range order.
# TYPE ims_media_relay_pool_pairs gauge
ims_media_relay_pool_pairs{pool="default",state="free"} 5
ims_media_relay_pool_pairs{pool="default",state="all"} 5
ims_media_relay_pool_pairs{pool="dedicated_1",state="free"} 0
ims_media_relay_pool_pairs{pool="dedicated_1",state="all"} 2
`
	if out.String() != want {
		t.Fatalf("unexpected names, counts or labels:\n%s", out.String())
	}
	if _, err := r.Delete(ctx, d.Key); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	writeMediaMetrics(&out, r)
	if !strings.Contains(out.String(), `ims_media_relay_pool_pairs{pool="dedicated_1",state="free"} 2`) {
		t.Fatal("missing release")
	}
}
