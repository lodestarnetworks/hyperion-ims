//go:build linux

package app

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const maxPermitBytes = 192

// Use a private directory on a local filesystem. Pin its identity across
// elections and exclude a second process using the same directory.
func (p *floatingPermit) directory() (*os.File, error) {
	// Some service sandboxes do not implement openat2. Walk every
	// component relative to a pinned parent and follow no links.
	const flags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", unix.O_PATH|flags, 0)
	if err != nil {
		return nil, err
	}
	rest := strings.TrimPrefix(p.path, "/")
	for {
		part, tail, more := strings.Cut(rest, "/")
		mode := unix.O_RDONLY
		if more {
			mode = unix.O_PATH
		}
		next, err := unix.Openat(fd, part, mode|flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, err
		}
		fd, rest = next, tail
		if !more {
			break
		}
	}
	d := os.NewFile(uintptr(fd), p.path)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 || int(st.Uid) != os.Geteuid() {
		d.Close()
		return nil, errors.New("expected private 0700 directory owned by the service user")
	}
	return d, nil
}

func (p *floatingPermit) open() error {
	d, err := p.directory()
	if err != nil {
		return err
	}
	if err := unix.Flock(int(d.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		d.Close()
		return fmt.Errorf("exclusive permit directory lock: %w", err)
	}
	p.dir = d
	return nil
}

func samePermitFile(a, b *os.File) bool {
	x, err := a.Stat()
	y, other := b.Stat()
	return err == nil && other == nil && os.SameFile(x, y)
}

func (p *floatingPermit) current() error {
	d, err := p.directory()
	if err != nil {
		return err
	}
	defer d.Close()
	if !samePermitFile(d, p.dir) {
		return errors.New("permit directory changed")
	}
	return nil
}

// Files contain a short, exact, opaque challenge. Reject links, devices,
// FIFOs, loose permissions, trailing data and incomplete writes.
func (p *floatingPermit) read(name string) (*os.File, []byte, error) {
	fd, err := unix.Openat(int(p.dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 ||
		(st.Mode&07777 != 0600 && st.Mode&07777 != 0400) || (int(st.Uid) != os.Geteuid() && st.Uid != 0) || st.Size < 1 || st.Size > maxPermitBytes {
		f.Close()
		return nil, nil, errors.New("invalid permit file type, size, owner or mode")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPermitBytes+1))
	if err != nil || len(b) != int(st.Size) {
		f.Close()
		return nil, nil, errors.New("permit file changed during read")
	}
	return f, b, nil
}

func (p *floatingPermit) publish(next string) error {
	if err := p.current(); err != nil {
		return err
	}
	if old, b, err := p.read("request"); err == nil {
		old.Close()
		if !bytes.HasPrefix(b, []byte("hyperion-v1 "+p.node+" ")) {
			return errors.New("unrecognised request file")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	tmp := ".request-" + rand.Text()
	dir := int(p.dir.Fd())
	fd, err := unix.Openat(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.WriteString(next)
	err = errors.Join(err, f.Close())
	if err == nil {
		err = unix.Renameat(dir, tmp, dir, "request")
	}
	if err != nil {
		_ = unix.Unlinkat(dir, tmp, 0)
	}
	return err
}

func (p *floatingPermit) match() (*os.File, error) {
	if err := p.current(); err != nil {
		return nil, err
	}
	request, b, err := p.read("request")
	if err != nil {
		return nil, err
	}
	request.Close()
	if string(b) != p.request {
		return nil, errors.New("request does not match this process")
	}
	f, b, err := p.read("grant")
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if string(b) != p.request || p.grant != nil && !samePermitFile(f, p.grant) {
		f.Close()
		return nil, errors.New("stale or replaced grant")
	}
	return f, nil
}

// Changes are only wake-ups. Always recheck the pinned directory, both
// files and the peer claims. If a watch is lost the regular poll remains.
func (p *floatingPermit) watch() (*os.File, error) {
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		return nil, err
	}
	mask := uint32(unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DONT_FOLLOW | unix.IN_ONLYDIR)
	if _, err := unix.InotifyAddWatch(fd, p.path, mask); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "floating-permit-watch"), nil
}
