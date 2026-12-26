package smsc

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/sms"
)

// TestStoredDestinationNormalised: a message an earlier version queued for
// the number as the handset wrote it ("07...", "0044...") is put under the
// international number when the queue is loaded, or when a node takes it
// over from one that stopped. So the handset's registration wakes it, and
// it goes to sip:+44... with the handset's other messages, rather than to
// sip:+07... from a queue of its own until it expires. Its status report
// still names the recipient as the sender wrote it (SMS-7).
func TestStoredDestinationNormalised(t *testing.T) {
	ts := newTestServer(t, nil)
	now := time.Now()
	stored := func(to string) (*qmsg, []byte) {
		p, err := sms.EncodePart("for "+to, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := &qmsg{ID: newID(), To: to, From: testSender, Created: now, Next: now, Expires: now.Add(time.Hour),
			Parts:  []qpart{{TPDU: sms.NewDeliver(sms.Number(testSender), 0, p, now.UTC()).Bytes()}},
			Report: &qreport{To: testSender, MR: 1, Recipient: to}}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return m, b
	}
	dir := t.TempDir()
	for _, to := range []string{"07700900123", "00447700900123"} {
		m, b := stored(to)
		if err := os.WriteFile(filepath.Join(dir, m.ID+fileExt), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	q, err := openQueue(dir, nil, ts.SMSC)
	if err != nil {
		t.Fatal(err)
	}
	ts.q = q
	block, err := aes.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sh := &shared{Share: Share{Self: "ims1", Put: func(string, []byte, time.Time) {}, Delete: func(string) {}}, aead: aead}
	ts.share.Store(sh)
	_, b := stored("07700900123")
	if err := ts.Adopt(sh.seal(b)); err != nil {
		t.Fatal(err)
	}

	q.mu.Lock()
	d, dests := q.dests["447700900123"], len(q.dests)
	if dests != 1 || d == nil || len(d.msgs) != 3 {
		q.mu.Unlock()
		t.Fatalf("%d destinations; for 447700900123: %v", dests, d)
	}
	for _, m := range d.msgs {
		if m.To != "447700900123" || m.Report.Recipient == "447700900123" {
			q.mu.Unlock()
			t.Fatalf("for %s, reported as for %s", m.To, m.Report.Recipient)
		}
		m.Next = now.Add(time.Hour) // the handset is away
	}
	q.touch(d, now)
	q.mu.Unlock()

	got := ts.handsets()
	ts.start()
	time.Sleep(50 * time.Millisecond)
	ts.q.wake("447700900123", false)
	eventually(t, "the messages, once the handset registered", func() bool {
		n := 0
		for _, g := range got() {
			if strings.HasPrefix(g, "447700900123: for ") {
				n++
			}
		}
		return n == 3
	})
}
