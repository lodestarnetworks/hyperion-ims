//go:build !linux

package ebpf

// Forwarder is not available off Linux.
type Forwarder struct{}

// New fails off Linux.
func New(ifaces []string) (*Forwarder, error) { return nil, ErrUnsupported }

func (f *Forwarder) Put(k Key, r Rule) error         { return ErrUnsupported }
func (f *Forwarder) Delete(k Key)                    {}
func (f *Forwarder) Counters(k Key) (Counters, bool) { return Counters{}, false }
func (f *Forwarder) Interfaces() map[string]int      { return nil }
func (f *Forwarder) Layer3(ifindex int) bool         { return false }
func (f *Forwarder) Close()                          {}
