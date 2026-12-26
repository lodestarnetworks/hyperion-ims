//go:build !linux

package failover

import "errors"

var errNotLinux = errors.New("failover: floating addresses need Linux")

func freeBind(fd uintptr) error { return errNotLinux }
func Acquire(a Address) error   { return errNotLinux }
func Release(a Address) error   { return errNotLinux }
func Held(a Address) bool       { return false }

func Present(a Address) (bool, error) { return false, errNotLinux }
