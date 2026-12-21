//go:build linux

package ebpf

import (
	"bytes"
	"debug/elf"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

//go:embed bpf/forward.o
var forwardObj []byte

const (
	bpfMapCreate     = 0
	bpfMapLookupElem = 1
	bpfMapUpdateElem = 2
	bpfMapDeleteElem = 3
	bpfProgLoad      = 5
	bpfLinkCreate    = 28
	progSchedCls     = 3
	tcxIngress       = 46
	pseudoMapFD      = 1
)

var ne = binary.NativeEndian

func bpf(cmd int, attr []byte) (int, error) {
	r, _, e := unix.Syscall(unix.SYS_BPF, uintptr(cmd), uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	runtime.KeepAlive(attr)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}

func ptr(b []byte) uint64 { return uint64(uintptr(unsafe.Pointer(&b[0]))) }

// Forwarder is the programs, their map and their links.
type Forwarder struct {
	mu        sync.Mutex
	mapFD     int
	progFD    map[string]int // by section: tc/eth, tc/ip
	keySize   int
	valSize   int
	links     map[string]int // interface name -> link fd
	ifindexes map[string]int
	layer3    map[int]bool // interfaces that carry bare IP packets
}

// Rule flags (forward.c).
const (
	outV6 = 1
	outL3 = 2
)

// kernelOK checks for tcx (Linux 6.6).
func kernelOK() bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	rel := unix.ByteSliceToString(u.Release[:])
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return false
	}
	maj, _ := strconv.Atoi(parts[0])
	min, _ := strconv.Atoi(strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' }))
	return maj > 6 || maj == 6 && min >= 6
}

type program struct {
	insns   []byte
	relocs  []int // byte offsets of map loads
	license string
	mapDef  [5]uint32
}

// object is the programs of forward.o, by section, sharing one map.
type object struct {
	progs   map[string]*program
	mapDef  [5]uint32
	license string
}

// Sections of the programs: Ethernet and bare IP interfaces.
const (
	secEth = "tc/eth"
	secIP  = "tc/ip"
)

// parse reads the programs, their map definition and relocations from the
// object file.
func parse(obj []byte) (*object, error) {
	f, err := elf.NewFile(bytes.NewReader(obj))
	if err != nil {
		return nil, err
	}
	o := &object{progs: map[string]*program{}}
	progIdx := map[int]*program{}
	mapsIdx := -1
	for i, s := range f.Sections {
		switch s.Name {
		case secEth, secIP:
			d, err := s.Data()
			if err != nil {
				return nil, err
			}
			p := &program{insns: append([]byte(nil), d...)}
			o.progs[s.Name] = p
			progIdx[i] = p
		case "maps":
			mapsIdx = i
			d, err := s.Data()
			if err != nil || len(d) < 20 {
				return nil, errors.New("ebpf: bad maps section")
			}
			for j := range o.mapDef {
				o.mapDef[j] = binary.LittleEndian.Uint32(d[j*4:])
			}
		case "license":
			d, _ := s.Data()
			o.license = strings.TrimRight(string(d), "\x00")
		}
	}
	if len(o.progs) != 2 || mapsIdx < 0 {
		return nil, errors.New("ebpf: the object lacks a program or the map")
	}
	syms, err := f.Symbols()
	if err != nil {
		return nil, err
	}
	for _, s := range f.Sections {
		p := progIdx[int(s.Info)]
		if s.Type != elf.SHT_REL || p == nil {
			continue
		}
		d, err := s.Data()
		if err != nil {
			return nil, err
		}
		for off := 0; off+16 <= len(d); off += 16 {
			rOff := binary.LittleEndian.Uint64(d[off:])
			info := binary.LittleEndian.Uint64(d[off+8:])
			sym := int(info >> 32)
			if sym < 1 || sym > len(syms) || int(syms[sym-1].Section) != mapsIdx {
				return nil, fmt.Errorf("ebpf: relocation against an unknown symbol %d", sym)
			}
			if int(rOff)+16 > len(p.insns) || p.insns[rOff] != 0x18 {
				return nil, errors.New("ebpf: a map relocation is not on a 64-bit load")
			}
			p.relocs = append(p.relocs, int(rOff))
		}
	}
	for _, p := range o.progs {
		p.license, p.mapDef = o.license, o.mapDef
	}
	return o, nil
}

// Interface types (ARPHRD_*) the programs attach to: Ethernet, and those
// carrying bare IP packets (tun, WireGuard and GTP devices, IP tunnels).
var layer3Types = map[int]bool{65534: true, 768: true, 769: true, 776: true, 778: true}

func linkType(name string) (int, error) {
	b, err := os.ReadFile("/sys/class/net/" + name + "/type")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// New loads the program and attaches it to the interfaces' ingress.
func New(ifaces []string) (*Forwarder, error) {
	if !kernelOK() {
		return nil, ErrUnsupported
	}
	o, err := parse(forwardObj)
	if err != nil {
		return nil, err
	}
	fw := &Forwarder{mapFD: -1, progFD: map[string]int{}, links: map[string]int{}, ifindexes: map[string]int{}, layer3: map[int]bool{},
		keySize: int(o.mapDef[1]), valSize: int(o.mapDef[2])}
	attr := make([]byte, 72)
	ne.PutUint32(attr[0:], o.mapDef[0])
	ne.PutUint32(attr[4:], o.mapDef[1])
	ne.PutUint32(attr[8:], o.mapDef[2])
	ne.PutUint32(attr[12:], o.mapDef[3])
	ne.PutUint32(attr[16:], o.mapDef[4])
	copy(attr[28:44], "hx_fwd")
	if fw.mapFD, err = bpf(bpfMapCreate, attr); err != nil {
		return nil, fmt.Errorf("ebpf: map: %w", err)
	}
	for _, sec := range []string{secEth, secIP} {
		p := o.progs[sec]
		for _, off := range p.relocs {
			p.insns[off+1] = p.insns[off+1]&0x0F | pseudoMapFD<<4
			ne.PutUint32(p.insns[off+4:], uint32(fw.mapFD))
		}
		fd, err := fw.load(p, 0)
		if err != nil {
			// Again with the verifier's log, to say why.
			log := make([]byte, 1<<16)
			if _, err2 := fw.loadLog(p, log); err2 != nil {
				fw.Close()
				return nil, fmt.Errorf("ebpf: the kernel refused the %s program: %v: %s", sec, err2, tail(log))
			}
			fw.Close()
			return nil, fmt.Errorf("ebpf: program: %w", err)
		}
		fw.progFD[sec] = fd
	}
	for _, name := range ifaces {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			fw.Close()
			return nil, err
		}
		typ, err := linkType(name)
		if err != nil {
			fw.Close()
			return nil, err
		}
		prog := fw.progFD[secEth]
		switch {
		case typ == 1 && len(ifi.HardwareAddr) == 6:
		case layer3Types[typ]:
			prog = fw.progFD[secIP]
			fw.layer3[ifi.Index] = true
		default:
			fw.Close()
			return nil, fmt.Errorf("ebpf: %s is neither an Ethernet interface nor one carrying bare IP packets (type %d)", name, typ)
		}
		la := make([]byte, 64)
		ne.PutUint32(la[0:], uint32(prog))
		ne.PutUint32(la[4:], uint32(ifi.Index))
		ne.PutUint32(la[8:], tcxIngress)
		fd, err := bpf(bpfLinkCreate, la)
		if err != nil {
			fw.Close()
			return nil, fmt.Errorf("ebpf: attaching to %s: %w", name, err)
		}
		fw.links[name] = fd
		fw.ifindexes[name] = ifi.Index
	}
	return fw, nil
}

func (fw *Forwarder) load(p *program, logLevel int) (int, error) {
	return fw.loadWith(p, logLevel, nil)
}

func (fw *Forwarder) loadLog(p *program, log []byte) (int, error) {
	return fw.loadWith(p, 1, log)
}

func (fw *Forwarder) loadWith(p *program, logLevel int, log []byte) (int, error) {
	lic := append([]byte(p.license), 0)
	attr := make([]byte, 128)
	ne.PutUint32(attr[0:], progSchedCls)
	ne.PutUint32(attr[4:], uint32(len(p.insns)/8))
	ne.PutUint64(attr[8:], ptr(p.insns))
	ne.PutUint64(attr[16:], ptr(lic))
	if log != nil {
		ne.PutUint32(attr[24:], uint32(logLevel))
		ne.PutUint32(attr[28:], uint32(len(log)))
		ne.PutUint64(attr[32:], ptr(log))
	}
	copy(attr[48:64], "hx_forward")
	fd, err := bpf(bpfProgLoad, attr)
	runtime.KeepAlive(p.insns)
	runtime.KeepAlive(lic)
	runtime.KeepAlive(log)
	return fd, err
}

func tail(log []byte) string {
	s := strings.TrimRight(string(log), "\x00")
	if len(s) > 2000 {
		s = s[len(s)-2000:]
	}
	return s
}

// as16 is an address as the program keeps it (IPv4 as ::ffff:a.b.c.d).
func as16(a netip.Addr) [16]byte { return a.As16() }

func (fw *Forwarder) key(k Key) []byte {
	b := make([]byte, fw.keySize)
	d, s := as16(k.Dst.Addr()), as16(k.Src.Addr())
	copy(b[0:16], d[:])
	copy(b[16:32], s[:])
	binary.BigEndian.PutUint16(b[32:], k.Dst.Port())
	binary.BigEndian.PutUint16(b[34:], k.Src.Port())
	return b
}

// Put installs (or replaces) a rule. Addresses of either family; a
// packet changes family when its rule's addresses are of the other one.
func (fw *Forwarder) Put(k Key, r Rule) error {
	if r.Src.Addr().Is4() != r.Dst.Addr().Is4() || k.Src.Addr().Is4() != k.Dst.Addr().Is4() {
		return errors.New("ebpf: a key's or a rule's two addresses must be of one family")
	}
	for _, a := range []netip.Addr{k.Src.Addr(), k.Dst.Addr(), r.Src.Addr(), r.Dst.Addr()} {
		if a.Is4In6() || a.Zone() != "" {
			return errors.New("ebpf: use plain IPv4 addresses, without zones")
		}
	}
	key := fw.key(k)
	val := make([]byte, fw.valSize)
	s, d := as16(r.Src.Addr()), as16(r.Dst.Addr())
	copy(val[0:16], s[:])
	copy(val[16:32], d[:])
	binary.BigEndian.PutUint16(val[32:], r.Src.Port())
	binary.BigEndian.PutUint16(val[34:], r.Dst.Port())
	ne.PutUint32(val[36:], uint32(r.Ifindex))
	var flags uint32
	if r.Dst.Addr().Is6() {
		flags |= outV6
	}
	fw.mu.Lock()
	if fw.layer3[r.Ifindex] {
		flags |= outL3
	}
	fw.mu.Unlock()
	ne.PutUint32(val[40:], flags)
	attr := make([]byte, 32)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	ne.PutUint32(attr[0:], uint32(fw.mapFD))
	ne.PutUint64(attr[8:], ptr(key))
	ne.PutUint64(attr[16:], ptr(val))
	_, err := bpf(bpfMapUpdateElem, attr)
	runtime.KeepAlive(key)
	runtime.KeepAlive(val)
	return err
}

// Delete removes a rule.
func (fw *Forwarder) Delete(k Key) {
	key := fw.key(k)
	attr := make([]byte, 32)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	ne.PutUint32(attr[0:], uint32(fw.mapFD))
	ne.PutUint64(attr[8:], ptr(key))
	_, _ = bpf(bpfMapDeleteElem, attr)
	runtime.KeepAlive(key)
}

// Counters reads a rule's counters.
func (fw *Forwarder) Counters(k Key) (Counters, bool) {
	key := fw.key(k)
	val := make([]byte, fw.valSize)
	attr := make([]byte, 32)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	ne.PutUint32(attr[0:], uint32(fw.mapFD))
	ne.PutUint64(attr[8:], ptr(key))
	ne.PutUint64(attr[16:], ptr(val))
	_, err := bpf(bpfMapLookupElem, attr)
	runtime.KeepAlive(key)
	runtime.KeepAlive(val)
	if err != nil || len(val) < 64 {
		return Counters{}, false
	}
	return Counters{Packets: ne.Uint64(val[48:]), Bytes: ne.Uint64(val[56:])}, true
}

// Layer3 reports whether an attached interface carries bare IP packets
// (a tun device such as ogstun, or an IP tunnel).
func (fw *Forwarder) Layer3(ifindex int) bool {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return fw.layer3[ifindex]
}

// Interfaces maps the attached interfaces to their indexes.
func (fw *Forwarder) Interfaces() map[string]int {
	out := map[string]int{}
	for k, v := range fw.ifindexes {
		out[k] = v
	}
	return out
}

// Close detaches the program and frees everything.
func (fw *Forwarder) Close() {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	for name, fd := range fw.links {
		_ = unix.Close(fd)
		delete(fw.links, name)
	}
	for sec, fd := range fw.progFD {
		_ = unix.Close(fd)
		delete(fw.progFD, sec)
	}
	if fw.mapFD >= 0 {
		_ = unix.Close(fw.mapFD)
		fw.mapFD = -1
	}
}
