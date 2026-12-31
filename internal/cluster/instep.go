package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// Whether a node that has come back has caught up with another one.
//
// Repair brings a node what it lacks, and does not say when it is done. Nor do
// two nodes have the same at any moment while things change all the time. So the
// contents are compared by the parts that repair divides them into. A part that
// was the same at both once stays so: what is published after that comes over
// the link in time, like everything else. The node has caught up when that is so
// for each part. A link that comes up anew begins anew.

const partsRPC = "cluster.parts"

// partsOf answers with the sums of the parts of some namespaces, if this node
// keeps them.
func (c *Cluster) partsOf(_ context.Context, _ string, body json.RawMessage) (any, error) {
	var namespaces []string
	if err := json.Unmarshal(body, &namespaces); err != nil {
		return nil, err
	}
	self, now, sums := c.selfCopy(), time.Now(), map[string][]byte{}
	for _, ns := range namespaces {
		if self.WantsNS(ns) {
			sums[ns] = c.st.bucketSums(ns, now)
		}
	}
	return sums, nil
}

// InStep reports whether this node has all that another one has of some
// namespaces. It asks the other node about the parts that were not the same yet,
// so it is asked again until it is. Nobody is in step with a node of an earlier
// version, which does not say.
func (c *Cluster) InStep(ctx context.Context, node string, namespaces ...string) bool {
	c.mu.RLock()
	l := c.links[node]
	c.mu.RUnlock()
	if l == nil {
		return false
	}
	var ask []string
	l.stepMu.Lock()
	for _, ns := range namespaces {
		if l.step[ns] == nil || l.step[ns].left > 0 {
			ask = append(ask, ns)
		}
	}
	l.stepMu.Unlock()
	if len(ask) == 0 {
		return true
	}
	var theirs map[string][]byte
	if c.Call(ctx, node, partsRPC, ask, &theirs) != nil {
		return false
	}
	all, now := true, time.Now()
	for _, ns := range ask {
		sums := theirs[ns]
		if len(sums) != bucketCount*digestSize {
			return false
		}
		mine := c.st.bucketSums(ns, now)
		l.stepMu.Lock()
		p := l.step[ns]
		if p == nil {
			if l.step == nil {
				l.step = map[string]*progress{}
			}
			p = &progress{left: bucketCount}
			l.step[ns] = p
		}
		for i := range bucketCount {
			at := i * digestSize
			if !p.same[i] && bytes.Equal(sums[at:at+digestSize], mine[at:at+digestSize]) {
				p.same[i] = true
				p.left--
			}
		}
		all = all && p.left == 0
		l.stepMu.Unlock()
	}
	return all
}

// progress is which parts of a namespace were the same at both ends of a link
// since it came up, and how many are left.
type progress struct {
	same [bucketCount]bool
	left int
}
