//go:build !linux

package callset

func (r *Run) timestampedReader(f *flow) func() { return nil }
