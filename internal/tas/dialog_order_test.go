package tas

import (
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// TestOrderedRequestKeepsStateOrder: NOTIFYs built at once from goroutines
// report their state in CSeq order, so the one a phone keeps (the highest
// CSeq, RFC 3261 §12.2.2) reports the latest mailbox or conference state.
func TestOrderedRequestKeepsStateOrder(t *testing.T) {
	d := &dialog{callID: "order-1", local: "<sip:tas@192.0.2.2>;tag=a", remote: "<sip:+441632960001@192.0.2.1>;tag=b", target: "sip:+441632960001@192.0.2.1:5060"}
	var state atomic.Int64
	type built struct{ cseq, state int }
	var (
		mu  sync.Mutex
		got []built
		wg  sync.WaitGroup
	)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				m := d.orderedRequest(sip.MethodNotify, func() (string, []byte) {
					runtime.Gosched()
					return "text/plain", []byte(strconv.FormatInt(state.Add(1), 10))
				})
				n, _, _ := m.CSeq()
				s, _ := strconv.Atoi(string(m.Body))
				mu.Lock()
				got = append(got, built{int(n), s})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Slice(got, func(i, j int) bool { return got[i].cseq < got[j].cseq })
	for i := 1; i < len(got); i++ {
		if got[i].state <= got[i-1].state {
			t.Fatalf("CSeq %d reports state %d, older than CSeq %d's %d", got[i].cseq, got[i].state, got[i-1].cseq, got[i-1].state)
		}
	}
}
