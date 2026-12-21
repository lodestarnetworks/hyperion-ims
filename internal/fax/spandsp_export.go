//go:build cgo && linux

package fax

/*
#include <stdint.h>
*/
import "C"

import "unsafe"

// Callbacks from spandsp. They run inside engine calls (engine.mu held),
// so they only hand data on.

//export hxFaxPhaseE
func hxFaxPhaseE(s unsafe.Pointer, user unsafe.Pointer, code C.int) {
	if e := lookup(uintptr(user)); e != nil && e.onDone != nil {
		e.onDone(int(code))
	}
}

//export hxT38Tx
func hxT38Tx(s unsafe.Pointer, user unsafe.Pointer, buf *C.uint8_t, n C.int, count C.int) C.int {
	if e := lookup(uintptr(user)); e != nil && e.onIFP != nil && n > 0 {
		e.onIFP(C.GoBytes(unsafe.Pointer(buf), n), int(count))
	}
	return 0
}
