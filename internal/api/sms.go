package api

import "net/http"

// smsStatus is the SMS server's routes, queue and counts: never a number
// or a message's text.
func (s *Server) smsStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"enabled": s.App.Env.Cfg().SMS.Enabled}
	if s.App.SMS != nil {
		out["status"] = s.App.SMS.Status()
	}
	writeJSON(w, 200, out)
}
