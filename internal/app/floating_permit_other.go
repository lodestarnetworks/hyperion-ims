//go:build !linux

package app

import (
	"errors"
	"os"
)

var errPermitOS = errors.New("cluster.floating_permit requires Linux")

func (*floatingPermit) open() error              { return errPermitOS }
func (*floatingPermit) publish(string) error     { return errPermitOS }
func (*floatingPermit) match() (*os.File, error) { return nil, errPermitOS }

func (*floatingPermit) watch() (*os.File, error) { return nil, errPermitOS }
