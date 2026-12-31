package scscf

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// A restarted node may have only the outbound Record-Route. A known
// strict trunk still cannot take raw SDP. A tracked leg uses its own
// original decision, including any requirement inherited from a primary.
func (s *SCSCF) untrackedRelayRequired(popped []sip.Addr) bool {
	for _, route := range popped {
		if id, ok := route.URI.Param("trunk"); ok && id != "" {
			if t := s.Cfg().Trunk(id); t != nil && t.RequireMediaRelay {
				return true
			}
		}
	}
	return false
}

// validRelayBody accepts a delayed offer or one unambiguous SDP, possibly
// alongside supplementary-service XML. Message.SetSDP rewrites only the
// first SDP, and Message.Parts tolerates malformed MIME. Check the raw
// envelope here before treating a body as a delayed offer or rewriting it.
func validRelayBody(m *sip.Message) bool {
	if len(m.Body) == 0 {
		return true
	}
	if m.Count(sip.HdrContentType) != 1 || m.Has(sip.HdrContentEncoding) {
		return false
	}
	mt, params, err := mime.ParseMediaType(m.Get(sip.HdrContentType))
	if err != nil || mt != m.ContentType() {
		return false
	}
	switch mt {
	case "application/sdp":
		_, err = media.ValidateRelaySDP(m.Body)
		return err == nil
	case "multipart/mixed":
		if params["boundary"] == "" {
			return false
		}
	default:
		return false
	}

	reader := multipart.NewReader(bytes.NewReader(m.Body), params["boundary"])
	found := false
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return found
		}
		if err != nil || len(part.Header.Values("Content-Type")) != 1 ||
			len(part.Header.Values("Content-Encoding")) != 0 {
			return false
		}
		switch strings.ToLower(part.Header.Get("Content-Transfer-Encoding")) {
		case "", "7bit", "8bit", "binary":
		default:
			return false
		}
		ct, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil || strings.HasPrefix(ct, "multipart/") {
			return false
		}
		if ct == "application/sdp" {
			if found {
				return false
			}
			body, err := io.ReadAll(part)
			if err != nil {
				return false
			}
			if _, err := media.ValidateRelaySDP(body); err != nil {
				return false
			}
			found = true
		} else if ct != "application/xml" && ct != "text/xml" && !strings.HasSuffix(ct, "+xml") {
			return false
		}
	}
}

// dialogMediaBody distinguishes a negotiation from non-media signalling
// such as DTMF in an INFO. A multipart body must first be unambiguous,
// even if the generic SIP parser could not locate its SDP.
func dialogMediaBody(m *sip.Message) bool {
	if len(m.Body) == 0 {
		return false
	}
	method := m.Method
	if !m.IsRequest() {
		method = m.CSeqMethod()
	}
	switch method {
	case sip.MethodInvite, sip.MethodUpdate, sip.MethodPrack, sip.MethodAck:
		return true
	}
	return core.HasSDP(m) || m.Count(sip.HdrContentType) > 1 || strings.HasPrefix(m.ContentType(), "multipart/")
}
