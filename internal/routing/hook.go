package routing

// The routing webhook: before the rules, a program of the operator's (any
// language, any host) can decide where a call goes, as Kamailio scripts
// do with http_async_client and rtjson. It is asked with the call's
// details and answers route, reject, voicemail, onnet, or continue (the
// rules decide). Emergency calls never wait for it.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// HookRequest is what the webhook is sent.
type HookRequest struct {
	Direction string    `json:"direction"`
	Method    string    `json:"method"`
	Number    string    `json:"number"`
	From      string    `json:"from"`
	Source    string    `json:"source,omitempty"`
	Trunk     string    `json:"trunk,omitempty"`
	Node      string    `json:"node,omitempty"`
	Time      time.Time `json:"time"`
}

// HookAnswer is what it answers.
type HookAnswer struct {
	Action  string            `json:"action"` // route | reject | voicemail | onnet | continue
	Trunks  []string          `json:"trunks,omitempty"`
	Number  string            `json:"number,omitempty"`
	Code    int               `json:"code,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	Headers []config.HeaderOp `json:"headers,omitempty"`
	Charge  *bool             `json:"charge,omitempty"`
	Record  bool              `json:"record,omitempty"`
}

type hook struct {
	cfg    config.RouteHook
	node   string
	client *http.Client
	trunks map[string]bool
	// OnResult counts outcomes (decided, continue, error).
	onResult func(outcome string)
}

var hookClient = &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64, IdleConnTimeout: 90 * time.Second}}

// ask consults the webhook; ok is false to fall back to the rules.
func (h *hook) ask(q *Request) (Decision, bool, error) {
	body, _ := json.Marshal(HookRequest{Direction: q.Direction, Method: q.Method, Number: q.Number, From: q.From,
		Source: addrString(q), Trunk: q.Trunk, Node: h.node, Time: q.When})
	ctx, cancel := context.WithTimeout(context.Background(), h.cfg.Timeout.Duration)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return Decision{}, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.cfg.Secret != "" {
		// The program can check the request came from this IMS.
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		m := hmac.New(sha256.New, []byte(h.cfg.Secret))
		m.Write([]byte(ts + "." + string(body)))
		req.Header.Set("X-Hyperion-Timestamp", ts)
		req.Header.Set("X-Hyperion-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return Decision{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return Decision{}, false, fmt.Errorf("routing webhook answered %d", resp.StatusCode)
	}
	var a HookAnswer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&a); err != nil {
		return Decision{}, false, fmt.Errorf("routing webhook answer: %w", err)
	}
	d := Decision{Action: a.Action, Trunks: a.Trunks, Number: q.Number, Code: a.Code, Reason: a.Reason, Headers: a.Headers,
		Charge: a.Charge, Record: a.Record, Hook: true}
	if a.Number != "" {
		d.Number = a.Number
	}
	switch a.Action {
	case "continue", "":
		return Decision{}, false, nil
	case "route":
		if len(a.Trunks) == 0 {
			return Decision{}, false, fmt.Errorf("routing webhook: route without trunks")
		}
		for _, t := range a.Trunks {
			if !h.trunks[t] {
				return Decision{}, false, fmt.Errorf("routing webhook: no trunk %q", t)
			}
		}
	case "reject":
		if d.Code < 400 || d.Code > 699 {
			d.Code = 403
		}
	case "voicemail", "onnet":
	default:
		return Decision{}, false, fmt.Errorf("routing webhook: unknown action %q", a.Action)
	}
	for _, op := range a.Headers {
		if !slices.Contains([]string{"add", "set", "remove"}, op.Op) || op.Name == "" {
			return Decision{}, false, fmt.Errorf("routing webhook: bad header operation %+v", op)
		}
	}
	return d, true, nil
}

func addrString(q *Request) string {
	if q.Source.IsValid() {
		return q.Source.String()
	}
	return ""
}
