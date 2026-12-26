// Package safe contains failures. A panic in code that handles one message,
// connection, stream, call or timer must end only that unit of work, never
// the process: every goroutine that handles network input or runs a
// callback defers Recover (or Handle) at its root.
//
// A crash in C code (cgo codecs) is a signal, not a panic, and cannot be
// recovered here: range-check what reaches C instead.
package safe

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
)

var panics atomic.Uint64

// Recover stops a panic in the goroutine that defers it, logs it with its
// stack and counts it (Panics). Defer it directly, as
//
//	defer safe.Recover(log, "sip reader")
//
// because recover works only in the deferred call itself. A nil logger
// logs to slog.Default.
func Recover(log *slog.Logger, where string) {
	if p := recover(); p != nil {
		report(log, where, p)
	}
}

// Handle is Recover followed by a clean-up that runs only after a panic,
// such as closing the connection or ending the call the goroutine served:
//
//	defer safe.Handle(log, "diameter peer", func(any) { conn.Close() })
func Handle(log *slog.Logger, where string, after func(p any)) {
	if p := recover(); p != nil {
		report(log, where, p)
		if after != nil {
			after(p)
		}
	}
}

// Go runs fn on a new goroutine that recovers from a panic (Recover).
func Go(log *slog.Logger, where string, fn func()) {
	go func() {
		defer Recover(log, where)
		fn()
	}()
}

// Run calls fn and recovers from a panic in it, reporting whether fn
// returned normally. Use it around a callback run on a shared goroutine
// (a timer wheel, a reader loop) so that the loop carries on.
func Run(log *slog.Logger, where string, fn func()) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			report(log, where, p)
			ok = false
		}
	}()
	fn()
	return true
}

// Panics is the number of panics recovered since the process started
// (exported as ims_panics_recovered_total).
func Panics() uint64 { return panics.Load() }

func report(log *slog.Logger, where string, p any) {
	panics.Add(1)
	if log == nil {
		log = slog.Default()
	}
	log.Error("recovered from panic", "where", where, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
}
