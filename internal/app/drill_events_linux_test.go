//go:build linux

package app

import (
	"errors"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// In a 1,000-call failover only 2,000 of the 8,000 sockets normally have
// an RTP packet waiting. Watch all queues in the kernel, but wait for the
// process lock before asking for events. Each event starts that socket's
// ordinary reader exactly once. Neither this poller nor a test endpoint
// takes a packet out of the queue.
type drillEvents struct {
	fd        int
	stop      chan struct{}
	wg        sync.WaitGroup
	mu        sync.Mutex
	sequence  int32
	waiting   map[int32]chan struct{}
	delivered int
	started   bool
}

func newDrillEvents(t *testing.T) *drillEvents {
	fd, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	lossCheck(t, err)
	e := &drillEvents{fd: fd, stop: make(chan struct{}), waiting: make(map[int32]chan struct{})}
	t.Cleanup(func() {
		close(e.stop)
		e.wg.Wait()
		if err := unix.Close(e.fd); err != nil {
			t.Error(err)
		}
	})
	return e
}

// Registration identifiers are never reused. An event still in the kernel
// when a phone hangs up cannot wake a new call using the same UDP port.
func (e *drillEvents) add(c *net.UDPConn) (int32, chan struct{}, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started || e.sequence == math.MaxInt32 {
		return 0, nil, errors.New("readiness registration closed")
	}
	e.sequence++
	id := e.sequence
	var watchErr error
	if err := raw.Control(func(fd uintptr) {
		watchErr = unix.EpollCtl(e.fd, unix.EPOLL_CTL_ADD, int(fd), &unix.EpollEvent{Events: unix.EPOLLIN | unix.EPOLLONESHOT, Fd: id})
	}); err != nil {
		return 0, nil, err
	}
	if watchErr != nil {
		return 0, nil, watchErr
	}
	ch := make(chan struct{})
	e.waiting[id] = ch
	return id, ch, nil
}

func (e *drillEvents) signal(id int32, ready bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ch := e.waiting[id]; ch != nil {
		if ready {
			e.delivered++
		}
		close(ch)
		delete(e.waiting, id)
	}
}

func (e *drillEvents) counts() (int, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.waiting), e.delivered
}

func (e *drillEvents) start(t *testing.T) {
	t.Helper()
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		t.Fatal("repeated reader activation")
	}
	e.started = true
	e.mu.Unlock()
	e.wg.Go(func() {
		var batch [128]unix.EpollEvent
		for {
			select {
			case <-e.stop:
				return
			default:
			}
			if left, _ := e.counts(); left == 0 {
				return
			}
			n, err := unix.EpollWait(e.fd, batch[:], 100)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				t.Errorf("relay readiness: %v", err)
				return
			}
			for _, event := range batch[:n] {
				e.signal(event.Fd, true)
			}
		}
	})
}

func TestDrillEvents(t *testing.T) {
	e := newDrillEvents(t)
	bind := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		lossCheck(t, err)
		t.Cleanup(func() { c.Close() })
		lossCheck(t, c.SetDeadline(time.Now().Add(4*time.Second)))
		return c
	}
	send, old, a, b := bind(), bind(), bind(), bind()
	register := func(c *net.UDPConn) (int32, chan struct{}) {
		id, ch, err := e.add(c)
		lossCheck(t, err)
		return id, ch
	}
	post := func(c *net.UDPConn, data string) {
		_, err := send.WriteToUDP([]byte(data), c.LocalAddr().(*net.UDPAddr))
		lossCheck(t, err)
	}
	take := func(c *net.UDPConn, ch chan struct{}, want string) {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("socket did not wake")
		}
		var buf [32]byte
		n, _, err := c.ReadFromUDP(buf[:])
		lossCheck(t, err)
		if string(buf[:n]) != want {
			t.Fatal("poller changed the queued data")
		}
	}
	silent := func(ch chan struct{}) {
		select {
		case <-ch:
			t.Fatal("premature wake")
		default:
		}
	}
	retired, drop := register(old)
	post(old, "old")
	lossCheck(t, old.Close())
	e.signal(retired, false)
	select {
	case <-drop:
	default:
		t.Fatal("retired socket left asleep")
	}
	i, first := register(a)
	j, second := register(b)
	post(a, "waiting")
	silent(first)
	silent(second)
	e.start(t)
	take(a, first, "waiting")
	e.signal(retired, true)
	e.signal(i, true)
	silent(second)
	if n, signalled := e.counts(); n != 1 || signalled != 1 {
		t.Fatal("duplicate or retired event counted")
	}
	if _, _, err := e.add(send); err == nil {
		t.Fatal("late registration")
	}
	post(b, "later")
	take(b, second, "later")
	e.signal(j, false)
	if n, signalled := e.counts(); n != 0 || signalled != 2 {
		t.Fatal("residual reader")
	}
}
