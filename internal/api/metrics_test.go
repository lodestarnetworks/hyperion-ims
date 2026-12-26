package api

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// sipOptions asks the test node's SIP accounts listener for an answer, as
// a phone or monitoring does, and reports whether a 200 came back.
func sipOptions(t *testing.T, tag string, wait time.Duration) bool {
	t.Helper()
	c, err := net.Dial("udp", "127.0.0.1:35963")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lp := c.LocalAddr().(*net.UDPAddr).Port
	msg := fmt.Sprintf("OPTIONS sip:voice.test SIP/2.0\r\nVia: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-%s\r\nFrom: <sip:probe@voice.test>;tag=%s\r\n"+
		"To: <sip:voice.test>\r\nCall-ID: %s\r\nCSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", lp, tag, tag, tag)
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	return err == nil && strings.HasPrefix(string(buf[:n]), "SIP/2.0 200")
}

func getPage(t *testing.T, url string) string {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// TestJunkMethodsDoNotGrowMetrics: requests with made-up methods, sent to
// the SIP accounts listener before any authentication, are counted as
// "other" and cannot grow the metrics or put invalid UTF-8 on the page.
func TestJunkMethodsDoNotGrowMetrics(t *testing.T) {
	_, ts, _ := testServer(t)
	c, err := net.Dial("udp", "127.0.0.1:35963")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lp := c.LocalAddr().(*net.UDPAddr).Port
	send := func(i int, method string) {
		msg := method + " sip:x@voice.test SIP/2.0\r\n" +
			fmt.Sprintf("Via: SIP/2.0/UDP 127.0.0.1:%d;branch=z9hG4bK-junk-%d\r\n", lp, i) +
			"From: <sip:a@voice.test>;tag=1\r\nTo: <sip:b@voice.test>\r\n" +
			fmt.Sprintf("Call-ID: junk-%d\r\nCSeq: 1 %s\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n", i, method)
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	// Long methods and one that is not UTF-8, and then syntactically
	// valid methods this node does not know, which a proxy still takes
	// (RFC 3261 §16) and so counts.
	for i := 0; i < 60; i++ {
		send(i, fmt.Sprintf("%s%05d", strings.Repeat("Q", 20000), i))
		time.Sleep(2 * time.Millisecond)
	}
	send(60, "\xff\xfeBAD")
	const valid = 40
	for i := 0; i < valid; i++ {
		send(100+i, fmt.Sprintf("XJUNK%05d", i))
		time.Sleep(2 * time.Millisecond)
	}
	other := regexp.MustCompile(`(?m)^ims_sip_requests_total\{function="accounts",method="other"\} (\d+)$`)
	counted := func(page string) int {
		if m := other.FindStringSubmatch(page); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
		return 0
	}
	deadline := time.Now().Add(5 * time.Second)
	var page string
	for {
		page = getPage(t, ts.URL+"/metrics")
		if counted(page) >= valid || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := counted(page); n < valid {
		t.Errorf("%d requests counted as other, want at least %d", n, valid)
	}
	time.Sleep(200 * time.Millisecond)
	page = getPage(t, ts.URL+"/metrics")
	if !utf8.ValidString(page) {
		t.Error("the metrics page is not valid UTF-8")
	}
	if strings.Contains(page, "QQQQ") || strings.Contains(page, "BAD") || strings.Contains(page, "XJUNK") {
		t.Error("a made-up method became a label")
	}
	if len(page) > 200<<10 {
		t.Errorf("the metrics page is %d bytes", len(page))
	}
}

// smallSendBuffer makes the server's side of each connection fill up
// quickly when the client does not read.
type smallSendBuffer struct{ net.Listener }

func (l smallSendBuffer) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(4096)
	}
	return c, err
}

// TestStalledScrapeKeepsSIPRunning: a scraper that asks for /metrics and
// stops reading leaves no lock held, so new label sets are counted and SIP
// requests are answered while it hangs.
func TestStalledScrapeKeepsSIPRunning(t *testing.T) {
	s, _, _ := testServer(t)
	m := s.App.Env.M
	// A page far larger than the socket buffers.
	for i := 0; i < 1500; i++ {
		m.Sessions.With("scscf", "orig", fmt.Sprintf("%04d%s", i, strings.Repeat("R", 100))).Inc()
		m.Requests.With("pcscf", strings.Repeat("Q", 1000)+strconv.Itoa(i)).Inc()
	}
	ms := httptest.NewUnstartedServer(s.MetricsHandler())
	ms.Listener = smallSendBuffer{ms.Listener}
	ms.Start()
	t.Cleanup(ms.Close)
	if !sipOptions(t, "before", 3*time.Second) {
		t.Fatal("no answer to OPTIONS before the scrape")
	}
	d := net.Dialer{Control: func(_, _ string, rc syscall.RawConn) error {
		return rc.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2048) })
	}}
	hc, err := d.Dial("tcp", strings.TrimPrefix(ms.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	if _, err := hc.Write([]byte("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	created := make(chan struct{})
	go func() {
		m.Requests.With("scscf", "MESSAGE").Inc()
		m.Sessions.With("icscf", "term", "new").Inc()
		close(created)
	}()
	select {
	case <-created:
	case <-time.After(2 * time.Second):
		t.Error("a new label set waits for the stalled scrape")
	}
	if !sipOptions(t, "during", 3*time.Second) {
		t.Error("SIP is not answered while a scrape is stalled")
	}
	// Other scrapes are served meanwhile.
	if page := getPage(t, ms.URL+"/metrics"); !strings.Contains(page, "ims_sip_requests_total") {
		t.Error("a second scrape got no page while the first is stalled")
	}
}
