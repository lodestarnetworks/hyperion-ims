package api

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/accounts"
)

// SIP accounts (desk phones and softphones): the accounts and their
// registrations.

func (s *Server) accountsOr404(w http.ResponseWriter) *accounts.Accounts {
	if s.App.A == nil {
		fail(w, 404, errors.New("SIP accounts are not enabled (accounts.enabled)"))
		return nil
	}
	return s.App.A
}

type accountView struct {
	accounts.User
	Number   string             `json:"number"` // E.164 with its '+'
	HA1      string             `json:"ha1,omitempty"`
	Bindings []accounts.Binding `json:"bindings"`
}

func (s *Server) accountList(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	out := []accountView{}
	for _, u := range a.Users.List() {
		b := a.Bindings(u.Username)
		if b == nil {
			b = []accounts.Binding{}
		}
		v := accountView{User: u, Bindings: b}
		if u.Number != "" {
			v.Number = "+" + u.Number
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"accounts": out, "realm": s.App.Env.Cfg().Accounts.Realm})
}

func (s *Server) accountPut(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	var in struct {
		accounts.User
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		fail(w, 400, err)
		return
	}
	u := in.User
	u.Username = r.PathValue("user")
	if old, ok := a.Users.Get(u.Username); ok && in.Password == "" && u.HA1 == "" {
		u.HA1 = old.HA1 // keep the password
	}
	if in.Password != "" {
		u.HA1 = accounts.HA1(u.Username, s.App.Env.Cfg().Accounts.Realm, in.Password)
	}
	if err := a.Users.Put(u); err != nil {
		fail(w, 400, err)
		return
	}
	s.App.Env.Emit("accounts.change", "accounts", u.Username, "SIP account "+u.Username+" saved", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) accountDelete(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	if err := a.Users.Delete(r.PathValue("user")); err != nil {
		fail(w, 404, err)
		return
	}
	s.App.Env.Emit("accounts.change", "accounts", r.PathValue("user"), "SIP account removed", nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// accountImport takes CSV (username, password or ha1, number, name,
// enabled, pstn), the shape of a Kamailio subscriber export.
func (s *Server) accountImport(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	n, err := a.Users.ImportCSV(io.LimitReader(r.Body, 8<<20), s.App.Env.Cfg().Accounts.Realm)
	if err != nil {
		fail(w, 400, err)
		return
	}
	s.App.Env.Emit("accounts.change", "accounts", "", "Imported SIP accounts", map[string]any{"count": n})
	writeJSON(w, 200, map[string]any{"imported": n})
}

// accountSyncStatus is the last sync from the accounts database.
func (s *Server) accountSyncStatus(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	writeJSON(w, 200, map[string]any{"configured": s.App.Env.Cfg().Accounts.Sync.DSN != "", "last": a.LastSync()})
}

// accountSync syncs now.
func (s *Server) accountSync(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	st := a.SyncNow(r.Context())
	code := 200
	if !st.OK {
		code = 502
	}
	writeJSON(w, code, st)
}

// accountCreate makes an account, with a generated password unless one is
// given, and returns what its phone is set up with. The password is in
// this answer only: just its HA1 is kept.
func (s *Server) accountCreate(w http.ResponseWriter, r *http.Request) {
	a := s.accountsOr404(w)
	if a == nil {
		return
	}
	var in struct {
		Username    string `json:"username"`
		Number      string `json:"number"`
		Name        string `json:"name"`
		Password    string `json:"password"`
		Enabled     *bool  `json:"enabled"`
		PSTN        bool   `json:"pstn"`
		MaxContacts int    `json:"max_contacts"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		fail(w, 400, err)
		return
	}
	cfg := s.App.Env.Cfg()
	num := strings.TrimSpace(in.Number)
	if num != "" {
		num = s.App.Env.Routing().Nums.E164(num) // 02079460567 or +442079460567 -> 442079460567
	}
	user := strings.TrimSpace(in.Username)
	if user == "" {
		user = num
	}
	if user == "" {
		fail(w, 400, errors.New("give a number (and optionally a username)"))
		return
	}
	if _, exists := a.Users.Get(user); exists {
		fail(w, 409, fmt.Errorf("account %s already exists (PUT /api/v1/accounts/%s changes it)", user, user))
		return
	}
	pw := in.Password
	if pw == "" {
		pw = newPassword()
	} else if len(pw) < 12 {
		fail(w, 400, errors.New("passwords must have at least 12 characters (leave it empty to have one generated)"))
		return
	}
	u := accounts.User{Username: user, Number: num, Name: in.Name, HA1: accounts.HA1(user, cfg.Accounts.Realm, pw),
		Enabled: in.Enabled == nil || *in.Enabled, PSTN: in.PSTN, MaxContacts: in.MaxContacts}
	if err := a.Users.Put(u); err != nil {
		fail(w, 400, err)
		return
	}
	s.App.Env.Emit("accounts.change", "accounts", user, "SIP account "+user+" created by "+userOf(r), nil)
	stored, _ := a.Users.Get(user)
	v := accountView{User: stored, Bindings: []accounts.Binding{}}
	if stored.Number != "" {
		v.Number = "+" + stored.Number
	}
	writeJSON(w, 201, map[string]any{"account": v, "password": pw, "settings": s.sipSettings()})
}

// accountSettings is what phones are configured with.
func (s *Server) accountSettings(w http.ResponseWriter, r *http.Request) {
	if s.accountsOr404(w) == nil {
		return
	}
	writeJSON(w, 200, s.sipSettings())
}

func (s *Server) sipSettings() map[string]any {
	cfg := s.App.Env.Cfg()
	ac := cfg.Accounts
	servers := []map[string]any{}
	for _, name := range ac.Listeners {
		l, ok := cfg.ListenerByName(name)
		if !ok {
			continue
		}
		host, port, err := net.SplitHostPort(l.Address)
		if err != nil {
			continue
		}
		if l.Advertise != "" {
			host = l.Advertise
		}
		servers = append(servers, map[string]any{"transport": strings.ToUpper(l.Proto), "host": host, "port": port})
	}
	return map[string]any{
		"domain": ac.Domain, "realm": ac.Realm, "servers": servers, "srtp": ac.SRTP,
		"registration_seconds": ac.Registration.Default,
		"notes": []string{
			"Username and authentication name: the account's username. Server and domain: " + ac.Domain + ".",
			"Phones that support it should use TLS; SRTP is negotiated for phones that offer it.",
			"Calls to 999 and 112 always work, with or without PSTN access or credit.",
		},
	}
}

// newPassword is a random password for a phone: 20 characters without
// ones that look alike, about 115 bits.
func newPassword() string {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	limit := 256 - 256%len(alphabet) // no modulo bias
	out := make([]byte, 0, 20)
	buf := make([]byte, 32)
	for len(out) < 20 {
		_, _ = rand.Read(buf)
		for _, c := range buf {
			if int(c) < limit && len(out) < 20 {
				out = append(out, alphabet[int(c)%len(alphabet)])
			}
		}
	}
	return string(out)
}
