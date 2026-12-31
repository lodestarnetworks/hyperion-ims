//go:build linux

package n5

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// InspectReservations is for a quiescent local copy of data.dir. Never use
// openJournal here. It creates directories and removes temporary records.
func InspectReservations(data string) ReservationInventory {
	if len(data) >= unix.PathMax || !filepath.IsAbs(data) || filepath.Clean(data) != data {
		return ReservationInventory{Verdict: "invalid_input"}
	}
	dir, before, problem := inventoryStore(data)
	if problem != "" {
		return ReservationInventory{Verdict: problem}
	}
	return inspectStore(data, dir, before, maxPendingDeletes)
}

func inventoryProblem(err error) string {
	switch err {
	case unix.ENOENT:
		return "missing"
	case unix.ELOOP, unix.ENOTDIR:
		return "unsafe"
	default:
		return "unavailable"
	}
}

// Walk each component without following links. The only descriptor opened
// for reading is the directory itself. Fail if atime suppression is denied.
func inventoryStore(data string) (*os.File, unix.Stat_t, string) {
	const flags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	var st unix.Stat_t
	fd, err := unix.Open("/", unix.O_PATH|flags, 0)
	if err != nil {
		return nil, st, inventoryProblem(err)
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(data, "/"), "/") {
		if part == "" { // data.dir is /
			continue
		}
		next, err := unix.Openat(fd, part, unix.O_PATH|flags, 0)
		unix.Close(fd)
		if err != nil {
			return nil, st, inventoryProblem(err)
		}
		fd = next
	}
	store, err := unix.Openat(fd, "n5-reservations", unix.O_RDONLY|unix.O_NOATIME|flags, 0)
	unix.Close(fd)
	if err != nil {
		return nil, st, inventoryProblem(err)
	}
	dir := os.NewFile(uintptr(store), filepath.Join(data, "n5-reservations"))
	if unix.Fstat(store, &st) != nil {
		dir.Close()
		return nil, st, "unavailable"
	}
	if st.Mode&07777 != 0700 || st.Nlink == 0 {
		dir.Close()
		return nil, st, "unsafe"
	}
	return dir, st, ""
}

func sameInventory(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink &&
		a.Uid == b.Uid && a.Gid == b.Gid && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// Keep the original descriptor until the absolute path has been walked
// again. Reject a replacement, a metadata change or an incomplete read.
// A second enumeration of names confirms empty even on filesystems where
// ReadDir needs a separate metadata lookup for an unknown entry type.
func inspectStore(data string, dir *os.File, before unix.Stat_t, limit int) (out ReservationInventory) {
	defer func() {
		if dir.Close() != nil {
			out = ReservationInventory{Verdict: "unavailable"}
		}
	}()
	out = inventoryEntries(dir, before.Uid, limit)
	check, now, problem := inventoryStore(data)
	if problem != "" {
		return ReservationInventory{Verdict: "changed"}
	}
	defer func() {
		if check.Close() != nil {
			out = ReservationInventory{Verdict: "unavailable"}
		}
	}()
	if !sameInventory(before, now) {
		return ReservationInventory{Verdict: "changed"}
	}
	if out.Empty() {
		names, err := check.Readdirnames(1)
		if len(names) != 0 || err != io.EOF {
			return ReservationInventory{Verdict: "changed"}
		}
	}
	if unix.Fstat(int(check.Fd()), &now) != nil || !sameInventory(before, now) {
		return ReservationInventory{Verdict: "changed"}
	}
	return out
}

func inventoryEntries(dir *os.File, uid uint32, limit int) ReservationInventory {
	if limit < 1 || limit > maxPendingDeletes {
		return ReservationInventory{Verdict: "over_limit"}
	}
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && err != io.EOF {
		return ReservationInventory{Verdict: "unavailable"}
	}
	if len(entries) > limit {
		return ReservationInventory{Verdict: "over_limit"}
	}
	if len(entries) == 0 {
		if err != io.EOF {
			return ReservationInventory{Verdict: "unavailable"}
		}
		return ReservationInventory{Verdict: "empty"}
	}
	out := ReservationInventory{Verdict: "nonempty"}
	for _, entry := range entries {
		var st unix.Stat_t
		name := entry.Name()
		if unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return ReservationInventory{Verdict: "unavailable"}
		}
		sid, published := strings.CutSuffix(name, ".json")
		switch {
		case st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 ||
			st.Uid != uid || st.Size < 0 || st.Size > maxRecord:
			out.Invalid++
		case temporaryRecord(name):
			out.Temporary++
		case published && validSessionID(sid) && st.Size > 0:
			out.Records++
		default:
			out.Invalid++
		}
	}
	if out.Invalid != 0 {
		out.Verdict = "unsafe"
	}
	return out
}
