package n5

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Resource returns the session resource solely for the private checkpoint.
// Keep it off the public UE record and out of logs.
func (c *Client) Resource(sid string) string {
	c.smu.Lock()
	defer c.smu.Unlock()
	return c.sessions[sid]
}

// Restore accepts only a resource immediately under the configured PCF's
// collection. A stale checkpoint cannot redirect an update or deletion.
// Discovery-based sessions need a fresh binding after restart.
func (c *Client) Restore(sid, resource string) bool {
	return c.restore(c.conf().PCF, sid, resource)
}

// TakeOver is Restore for a session that another node of the cluster has had until
// now. It may be at a PCF that the BSF has named there: such a node's word is as
// good as this one's own.
func (c *Client) TakeOver(sid, resource string) bool {
	cfg := c.conf()
	if u, err := url.Parse(resource); cfg.PCF == "" && cfg.BSF != "" && err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		return c.restore(u.Scheme+"://"+u.Host, sid, resource)
	}
	return c.restore(cfg.PCF, sid, resource)
}

// await is the session that a notification is about. The PCF says a thing once: it
// waits for one that is not known here for as long as that may be on its way (Late).
func (c *Client) await(r *http.Request) (sid string) {
	sid = r.PathValue("sid")
	for c.Late != nil && c.Late() && r.Context().Err() == nil {
		c.smu.Lock()
		known := c.sessions[sid] != "" || c.pendingCreates[sid] != nil
		c.smu.Unlock()
		if known {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return sid
}

func (c *Client) restore(pcf, sid, resource string) bool {
	if c.RecoveryError() != nil || !trustedResource(pcf, sid, resource) {
		return false
	}
	c.smu.Lock()
	defer c.smu.Unlock()
	if c.journal != nil {
		d := c.deletes[sid]
		if d == nil || !d.claimable || d.terminated.Load() || c.sessions[sid] != resource {
			return false
		}
		delete(c.deletes, sid)
		c.journal.claimed.Add(1)
		return true
	}
	if _, duplicate := c.sessions[sid]; duplicate {
		return false
	}
	c.sessions[sid] = resource
	return true
}

// Forget has this client track a session no more: another node goes on with it.
// Nothing is released.
func (c *Client) Forget(sid string) {
	c.smu.Lock()
	defer c.smu.Unlock()
	if c.journal == nil && c.deletes[sid] == nil {
		delete(c.sessions, sid)
	}
}

func validSessionID(sid string) bool {
	if len(sid) != 27 || !strings.HasPrefix(sid, "n5-") {
		return false
	}
	_, err := hex.DecodeString(sid[3:])
	return err == nil
}

func trustedResource(pcf, sid, resource string) bool {
	base := strings.TrimRight(pcf, "/")
	if base == "" || !validSessionID(sid) {
		return false
	}
	id, ok := strings.CutPrefix(resource, base+"/npcf-policyauthorization/v1/app-sessions/")
	if !ok || id == "" || id == "." || id == ".." || len(id) > 256 {
		return false
	}
	for _, b := range id {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("-_.~", b) {
			continue
		}
		return false
	}
	return true
}
