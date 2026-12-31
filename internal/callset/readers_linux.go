//go:build linux

package callset

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// LabReaders is an opt-in arrangement for the synthetic phone receiver.
// One epoll loop per requested CPU reads a disjoint set of phone sockets.
// It never reads from a relay or chooses which received frames to count.
type LabReaders struct {
	r        *Run
	loops    []*phoneLoop
	inputs   []atomic.Pointer[phoneInput]
	stopping atomic.Bool
	once     sync.Once
	wg       sync.WaitGroup
	mu       sync.Mutex
	fault    error
	closed   int
}

type phoneLoop struct {
	cpu, ep int
	reads   atomic.Uint64
}

type phoneInput struct {
	f       *flow
	fd      int
	restore bool
}

// LabReceiveOn must be called once before Wait. The caller arranges
// affinity for the rest of the trial separately. CPUs are local test
// inputs, never values read from a message or subscriber setting.
func (r *Run) LabReceiveOn(cpus []int) (*LabReaders, error) {
	if r.readers != nil || !r.o.ObserveIngress || len(r.calls) == 0 || len(cpus) == 0 || len(cpus) > 16 || len(cpus) > 2*len(r.calls) {
		return nil, errors.New("invalid receiver layout")
	}
	var used unix.CPUSet
	for _, cpu := range cpus {
		if cpu < 0 || cpu >= 1024 || used.IsSet(cpu) {
			return nil, errors.New("invalid or repeated receiver CPU")
		}
		used.Set(cpu)
	}
	g := &LabReaders{r: r, inputs: make([]atomic.Pointer[phoneInput], 2*len(r.calls))}
	for _, cpu := range cpus {
		ep, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
		if err != nil {
			g.stop()
			return nil, err
		}
		l := &phoneLoop{cpu: cpu, ep: ep}
		g.loops = append(g.loops, l)
		ready := make(chan error, 1)
		g.wg.Go(func() { g.poll(l, ready) })
		if err := <-ready; err != nil {
			g.stop()
			return nil, fmt.Errorf("receive CPU %d: %w", cpu, err)
		}
	}
	r.readers = g
	return g, nil
}

func (g *LabReaders) fail(err error) {
	if err == nil {
		return
	}
	g.mu.Lock()
	if g.fault == nil {
		g.fault = err
	}
	g.mu.Unlock()
}

// Duplicate inside Control and retain only the private close-on-exec fd.
// The MSG_DONTWAIT receive never changes the phone's shared status flags.
// Wait joins all setup goroutines before it asks the readers to stop.
func (g *LabReaders) attach(i int, f *flow) {
	if i < 0 || i >= len(g.inputs) || f == nil || f.to == nil || g.stopping.Load() {
		g.fail(errors.New("unexpected receiver attachment"))
		return
	}
	raw, err := f.to.SyscallConn()
	if err != nil {
		g.fail(err)
		return
	}
	in := &phoneInput{f: f, fd: -1}
	var dupErr error
	err = raw.Control(func(fd uintptr) { in.fd, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0) })
	if err != nil || dupErr != nil {
		g.fail(errors.Join(err, dupErr))
		return
	}
	if !g.inputs[i].CompareAndSwap(nil, in) {
		g.fail(errors.Join(errors.New("repeated receiver attachment"), unix.Close(in.fd)))
		return
	}
	for _, opt := range []int{unix.SO_TIMESTAMP, unix.SO_TIMESTAMPING, unix.SO_TIMESTAMPNS} {
		v, err := unix.GetsockoptInt(in.fd, unix.SOL_SOCKET, opt)
		if err != nil {
			g.fail(err)
			return
		}
		if opt != unix.SO_TIMESTAMPNS {
			if v != 0 {
				g.fail(errors.New("conflicting timestamp mode"))
				return
			}
		} else if v == 0 {
			if err := unix.SetsockoptInt(in.fd, unix.SOL_SOCKET, opt, 1); err != nil {
				g.fail(err)
				return
			}
			in.restore = true
		}
	}
	// Publish everything the reader uses before registering with epoll.
	// One loop is the sole writer of this direction's receiver state.
	l := g.loops[(i/2+i%2)%len(g.loops)]
	g.fail(unix.EpollCtl(l.ep, unix.EPOLL_CTL_ADD, in.fd, &unix.EpollEvent{Events: unix.EPOLLIN, Fd: int32(i)}))
}

func readerAffinity(cpu int) error {
	var current unix.CPUSet
	if err := unix.SchedGetaffinity(0, &current); err != nil {
		return err
	}
	if current.Count() != 1 || !current.IsSet(cpu) {
		return errors.New("unexpected receiver thread affinity")
	}
	return nil
}

func (g *LabReaders) poll(l *phoneLoop, ready chan<- error) {
	// This thread may have launched a live child with Pdeathsig.
	// Retiring it at the end of the read loop can kill a surviving node.
	// Restore and verify its original affinity before giving it back.
	runtime.LockOSThread()
	var original unix.CPUSet
	if err := unix.SchedGetaffinity(0, &original); err != nil {
		runtime.UnlockOSThread()
		ready <- err
		return
	}
	defer func() {
		if err := unix.SchedSetaffinity(0, &original); err != nil {
			g.fail(fmt.Errorf("restore reader affinity: %w", err))
			return
		}
		var actual unix.CPUSet
		if err := unix.SchedGetaffinity(0, &actual); err != nil || actual != original {
			g.fail(errors.New("reader affinity not restored"))
			return
		}
		runtime.UnlockOSThread()
	}()
	var set unix.CPUSet
	set.Set(l.cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		ready <- err
		return
	}
	if err := readerAffinity(l.cpu); err != nil {
		ready <- err
		return
	}
	ready <- nil
	defer func() { g.fail(readerAffinity(l.cpu)) }()
	var batch [128]unix.EpollEvent
	var buf [2048]byte
	var control [128]byte
	for !g.stopping.Load() {
		n, err := unix.EpollWait(l.ep, batch[:], 10)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			g.fail(err)
			return
		}
		for _, ev := range batch[:n] {
			i := int(ev.Fd)
			if i < 0 || i >= len(g.inputs) || ev.Events&(unix.EPOLLHUP|unix.EPOLLERR) != 0 {
				g.fail(errors.New("invalid receiver event"))
				return
			}
			in := g.inputs[i].Load()
			if in == nil {
				g.fail(errors.New("unregistered input"))
				return
			}
			// Level triggering keeps a busy phone in rotation. Bound the work
			// per event so that one socket cannot starve its neighbours.
			for range 4 {
				before := g.r.clock.instant()
				n, m, flags, from, err := unix.Recvmsg(in.fd, buf[:], control[:], unix.MSG_DONTWAIT)
				after := g.r.clock.instant()
				if err == unix.EAGAIN || err == unix.EINTR {
					break
				}
				if err != nil {
					g.fail(err)
					return
				}
				var src netip.AddrPort
				switch a := from.(type) {
				case *unix.SockaddrInet4:
					src = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
				case *unix.SockaddrInet6:
					if a.ZoneId != 0 {
						g.fail(errors.New("scoped address unsupported in reader trial"))
						return
					}
					src = netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port))
				default:
					g.fail(errors.New("unexpected phone address"))
					return
				}
				l.reads.Add(1)
				g.r.noteIngress(in.f, buf[:], control[:], n, m, flags, src, before, after)
			}
		}
	}
}

func (g *LabReaders) stop() {
	g.once.Do(func() {
		g.stopping.Store(true)
		g.wg.Wait()
		for _, l := range g.loops {
			g.fail(unix.Close(l.ep))
		}
		for i := range g.inputs {
			in := g.inputs[i].Load()
			if in == nil {
				continue
			}
			if in.restore {
				g.fail(unix.SetsockoptInt(in.fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 0))
			}
			if err := unix.Close(in.fd); err != nil {
				g.fail(err)
			} else {
				g.closed++
			}
		}
	})
}

// Close joins readers and checks descriptor cleanup after Wait. It can
// also abandon setup before Wait starts. It must not race with Wait.
func (g *LabReaders) Close() (flows, closed int, reads uint64, err error) {
	g.stop()
	for _, l := range g.loops {
		reads += l.reads.Load()
	}
	for i := range g.inputs {
		if g.inputs[i].Load() != nil {
			flows++
		}
	}
	return flows, g.closed, reads, g.fault
}
