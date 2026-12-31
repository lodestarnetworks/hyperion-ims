package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// This is configuration preflight, not proof that new sockets can be
// opened or a peer is reachable. Never return a fingerprint of credentials.
type restorePreview struct {
	Allowed  bool     `json:"allowed"`
	Reason   string   `json:"reason,omitempty"`
	Node     string   `json:"node"`
	Expected string   `json:"expected"`
	Changes  []string `json:"changes"`
	Shared   []string `json:"shared"`
	Active   int      `json:"active_legs"`
}

// Caller holds cfgMu. Use a private copy of the historical configuration
// so that even a blocked preview cannot mutate an active reference.
func (s *Server) previewRestore(id int, saved, live *config.Config) restorePreview {
	p := restorePreview{Node: live.Node.Name, Changes: []string{}, Shared: []string{}, Reason: "Cannot compare these settings safely."}
	if s.App.Calls != nil {
		p.Active = s.App.Calls.LiveCount()
	}
	c := saved.Clone()
	if err := app.PrepareRestore(c, live); err != nil {
		p.Reason = err.Error()
		return p
	}
	c.RederiveDomain(live.IMS.Domain)
	if err := c.Validate(); err != nil {
		p.Reason = "These settings do not pass current validation."
		return p
	}
	old, err := json.Marshal(app.RedactedVersion(live))
	if err != nil {
		return p
	}
	next, err := json.Marshal(app.RedactedVersion(c))
	if err != nil {
		return p
	}
	var before, after map[string]json.RawMessage
	if json.Unmarshal(old, &before) != nil || json.Unmarshal(next, &after) != nil {
		return p
	}
	for k, b := range before {
		if !bytes.Equal(b, after[k]) {
			p.Changes = append(p.Changes, k)
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			p.Changes = append(p.Changes, k)
		}
	}
	sort.Strings(p.Changes)
	if s.App.Cluster != nil {
		for _, key := range c.Cluster.Share {
			a, e1 := sectionData(live, key)
			b, e2 := sectionData(c, key)
			if e1 != nil || e2 != nil {
				return p
			}
			if !bytes.Equal(a, b) {
				p.Shared = append(p.Shared, key)
			}
		}
	}
	if live.PermitRestartRequired(c) || live.Cluster.AccountRecoveryRestartRequired(c.Cluster) || live.EdgeMoves(c) || live.PCSCF.Rx.PolicyRestartRequired(c.PCSCF.Rx) {
		p.Reason = "This change requires a drain and restart."
		return p
	}
	latest := 0
	if list := s.App.Versions.List(); len(list) > 0 {
		latest = list[0].ID
	}
	sum := sha256.New()
	fmt.Fprintf(sum, "v1/%d/%d/", id, latest)
	sum.Write(old)
	sum.Write([]byte{0})
	sum.Write(next)
	p.Expected = fmt.Sprintf("%x", sum.Sum(nil))
	p.Allowed, p.Reason = true, ""
	return p
}
