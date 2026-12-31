//go:build linux

package callset

import (
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// Set the timestamp option before either phone starts sending. A socket
// may be reused for a later run, so restore the original mode on exit.
// Leave an existing microsecond or advanced timestamp mode untouched.
func (r *Run) timestampedReader(f *flow) func() {
	raw, err := f.to.SyscallConn()
	if err != nil {
		return nil
	}
	var active, restore bool
	err = raw.Control(func(fd uintptr) {
		for _, opt := range []int{unix.SO_TIMESTAMP, unix.SO_TIMESTAMPING} {
			value, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, opt)
			if e != nil || value != 0 {
				return
			}
		}
		set, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS)
		if e != nil {
			return
		}
		if set == 0 {
			if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1) != nil {
				return
			}
			restore = true
		}
		active = true
	})
	if err != nil || !active {
		return nil
	}
	return func() {
		if restore {
			defer raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 0)
			})
		}
		r.hearIngress(f)
	}
}

func (r *Run) hearIngress(f *flow) {
	var buf [2048]byte
	var control [128]byte

	for {
		before := r.clock.instant()
		n, m, flags, src, err := f.to.ReadMsgUDPAddrPort(buf[:], control[:])
		after := r.clock.instant()
		if err != nil {
			if e, ok := err.(net.Error); !ok || !e.Timeout() {
				f.rx.uncertain = true
			}
			return
		}
		r.noteIngress(f, buf[:], control[:], n, m, flags, src, before, after)
	}
}

// Both reader arrangements account for the exact same observations.
func (r *Run) noteIngress(f *flow, buf, control []byte, n, m, flags int, src netip.AddrPort, before, after ingressInstant) {
	if n < 0 || n > len(buf) || flags&unix.MSG_TRUNC != 0 {
		f.rx.uncertain = true
		f.rx.part(r.marks.part(after.mono)).wrong++
		return
	}
	p, sent, frame := r.arrival(f, buf[:n], src, after.mono)
	if p == nil {
		return
	}
	if p.ingress == nil {
		p.ingress = &Ingress{}
	}
	stamp := ingressStamp(control[:], m, flags)
	at, valid := p.ingress.observe(r.clock.zero.UnixNano(), sent, stamp, before, after)
	f.rx.interval(intervalPoint{frame: frame, sent: sent, stamp: at, read: after.mono, valid: valid}, &r.marks)
}

// ingressStamp accepts one native timespec from SO_TIMESTAMPNS. Zero
// means missing, malformed, duplicate or truncated ancillary data.
func ingressStamp(control []byte, n, flags int) int64 {
	if n <= 0 || n > len(control) || flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 {
		return 0
	}
	var stamp int64
	for data := control[:n]; len(data) != 0; {
		// ParseOneSocketControlMessage assumes at least a complete header.
		if len(data) < unix.CmsgLen(0) {
			return 0
		}
		h, body, rest, err := unix.ParseOneSocketControlMessage(data)
		if err != nil || len(rest) >= len(data) {
			return 0
		}
		data = rest
		if h.Level != unix.SOL_SOCKET || h.Type != unix.SCM_TIMESTAMPNS {
			continue
		}
		if stamp != 0 || len(body) != 2*unix.SizeofLong {
			return 0
		}
		var sec, ns int64
		switch unix.SizeofLong {
		case 8:
			sec = int64(binary.NativeEndian.Uint64(body))
			ns = int64(binary.NativeEndian.Uint64(body[8:]))
		case 4:
			sec = int64(int32(binary.NativeEndian.Uint32(body)))
			ns = int64(int32(binary.NativeEndian.Uint32(body[4:])))
		default:
			return 0
		}
		const second = int64(time.Second)
		if sec < 0 || ns < 0 || ns >= second || sec > (math.MaxInt64-ns)/second {
			return 0
		}
		stamp = sec*second + ns
		if stamp == 0 {
			return 0
		}
	}
	return stamp
}
