package tas

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

// RFC 4825 sections 7.11 and 8.5 assign one entity tag to the document
// and all its nodes. Hash the complete representation, including defaults.
func (t *TAS) simservsETag(v Services) string {
	document, _, _ := renderNode(t, v, "")
	digest := sha256.Sum256(document)
	return `"` + hex.EncodeToString(digest[:]) + `"`
}

// matchETags handles RFC 9110 entity-tag lists. A comma inside a quoted
// opaque tag is part of that tag, and backslash is an ordinary byte.
func matchETags(value, current string, weakOK bool) (match, valid bool) {
	value = strings.Trim(value, " \t")
	if value == "*" {
		return true, true
	}
	for value != "" {
		if value[0] == ',' {
			value = strings.TrimLeft(value[1:], " \t")
			continue
		}
		var weak bool
		value, weak = strings.CutPrefix(value, "W/")
		if len(value) == 0 || value[0] != '"' {
			return false, false
		}
		end := strings.IndexByte(value[1:], '"')
		if end < 0 {
			return false, false
		}
		tag := value[:end+2]
		for i := 1; i < len(tag)-1; i++ {
			if tag[i] < 0x21 || tag[i] == 0x7f {
				return false, false
			}
		}
		match = match || (weakOK || !weak) && tag == current
		value = strings.TrimLeft(value[len(tag):], " \t")
		if value != "" && value[0] != ',' {
			return false, false
		}
	}
	return match, true
}

// A successful return is zero. All simservs profiles exist implicitly
// from the operator defaults. RFC 4825 section 8.2.6 uses their ETag even
// for a PUT that would insert an element into an existing document.
func xcapPrecondition(r *http.Request, tag string) int {
	if values := r.Header.Values("If-Match"); len(values) > 0 {
		match, valid := matchETags(strings.Join(values, ","), tag, false)
		if !valid {
			return http.StatusBadRequest
		}
		if !match {
			return http.StatusPreconditionFailed
		}
	}
	if values := r.Header.Values("If-None-Match"); len(values) > 0 {
		match, valid := matchETags(strings.Join(values, ","), tag, true)
		if !valid {
			return http.StatusBadRequest
		}
		if match {
			if r.Method == http.MethodGet {
				return http.StatusNotModified
			}
			return http.StatusPreconditionFailed
		}
	}
	return 0
}

// serveSimservs is called after authorizing the request for this subscriber.
func (t *TAS) serveSimservs(w http.ResponseWriter, r *http.Request, key, node string, body []byte) {
	w.Header().Set("Cache-Control", "private, no-cache")
	switch r.Method {
	case http.MethodGet:
		svc, _ := t.Services(key)
		out, ctype, err := renderNode(t, svc, node)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		tag := t.simservsETag(svc)
		w.Header().Set("ETag", tag)
		if status := xcapPrecondition(r, tag); status != 0 {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", ctype)
		_, _ = w.Write(out)
	case http.MethodPut, http.MethodDelete:
		status := http.StatusOK
		var tag string
		saved, err := t.Store.update(key, Defaults(t.Cfg()), func(svc *Services) error {
			tag = t.simservsETag(*svc)
			_, _, lookupErr := renderNode(t, *svc, node)
			if lookupErr != nil && r.Method == http.MethodDelete {
				status = http.StatusNotFound
				return lookupErr
			}
			before := svc.Forwarding
			if err := applyNode(t, svc, node, r.Method, body); err != nil {
				status = http.StatusConflict
				return err
			}
			t.normalizeForwarding(svc)
			if err := t.newForwardingAllowed(key, before, *svc); err != nil {
				status = http.StatusConflict
				return err
			}
			if code := xcapPrecondition(r, tag); code != 0 {
				status = code
				return errors.New(http.StatusText(code))
			}
			if lookupErr != nil {
				// A PUT must leave the target selectable.
				if _, _, err := renderNode(t, *svc, node); err != nil {
					status = http.StatusConflict
					return errors.New("cannot insert selected node")
				}
				status = http.StatusCreated
			}
			return nil
		})
		if err != nil {
			switch {
			case errors.Is(err, errPersistServices):
				http.Error(w, "could not save service settings", http.StatusInternalServerError)
			case status == http.StatusPreconditionFailed:
				w.Header().Set("ETag", tag)
				w.WriteHeader(status)
			case status == http.StatusOK || status == http.StatusCreated: // invalid service settings
				http.Error(w, err.Error(), http.StatusConflict)
			default:
				http.Error(w, err.Error(), status)
			}
			return
		}
		w.Header().Set("ETag", t.simservsETag(saved))
		t.Emit("tas.services", "tas", key, "Changed by the handset (Ut)", nil)
		w.WriteHeader(status)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
