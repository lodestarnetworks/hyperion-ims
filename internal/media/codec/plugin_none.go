//go:build !cgo || !linux

package codec

import "errors"

func loadPluginFile(path string) (*Plugin, error) {
	return nil, errors.New("codec plug-ins need a Linux build with cgo")
}
