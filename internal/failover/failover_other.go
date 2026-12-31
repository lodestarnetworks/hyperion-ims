//go:build !linux

package failover

import (
	"errors"
	"net/netip"
)

var errNotLinux = errors.New("failover: floating addresses need Linux")

func freeBind(fd uintptr) error { return errNotLinux }
func Acquire(a Address) error   { return errNotLinux }
func Renew(a Address) error     { return errNotLinux }
func Release(a Address) error   { return errNotLinux }
func Held(a Address) bool       { return false }
func Usable(a Address) bool     { return true }

func Present(a Address) (bool, error) { return false, errNotLinux }
func Reclaim(a Address) (bool, error) { return false, errNotLinux }

func Watch(stop <-chan struct{}, lost func(netip.Addr)) error { return errNotLinux }
