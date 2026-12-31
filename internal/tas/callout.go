package tas

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/calls"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// callOut is a call the application server places itself to one of this
// node's subscribers (a wake-up call, a ring-back test), running an
// application on it once it is answered.
type callOut struct {
	Number     string
	CallerID   string // number shown (a service number such as "130")
	CallerName string
	Timeout    time.Duration
	App        string
	Run        func(c *Call)
}

// CallOut rings the subscriber's phones as the network does (none of the
// subscriber's incoming services take the call) and waits for the
// outcome: answered (the application then runs on its own), busy,
// no-answer, rejected or failed.
func (t *TAS) CallOut(ctx context.Context, o callOut) string {
	srv := t.Media()
	if srv == nil {
		return "failed"
	}
	ep, err := srv.NewEndpoint()
	if err != nil {
		return "failed"
	}
	leg := t.newDialog("call")
	leg.ep = ep
	// A panic before the application takes the call over ends the call
	// and closes its endpoint on its way out (releaseLeg); the job that
	// placed the call logs and counts it.
	answered, handed := false, false
	defer func() {
		if !handed {
			t.releaseLeg("tas call out", leg, answered, ep)
		}
	}()
	leg.term = true
	leg.callID = sip.NewCallID(t.Node.DefaultListener().Host())
	t.ownLegs.Store(leg.callID, struct{}{})
	defer t.ownLegs.Delete(leg.callID)
	target := t.targetURI(o.Number)
	from := t.targetURI(o.CallerID)
	if o.CallerID == "" {
		from = "sip:" + t.Cfg().IMS.Domain
	}
	fromHdr := "<" + from + ">"
	if o.CallerName != "" {
		fromHdr = `"` + strings.NewReplacer(`"`, "", `\`, "").Replace(o.CallerName) + `" ` + fromHdr
	}
	if o.Timeout <= 0 || o.Timeout > 5*time.Minute {
		o.Timeout = 30 * time.Second
	}
	ictx, cancel := context.WithTimeout(ctx, o.Timeout)
	code, err := t.invite(ictx, leg, fromHdr, target, from, ep.Offer(), nil)
	cancel()
	if code/100 != 2 {
		leg.end("tas")
		t.Log.Debug("TAS call out failed", "target", o.Number, "code", code, "err", err)
		switch {
		case code == 486 || code == 600:
			return "busy"
		case code == 408 || code == 480 || code == 487:
			return "no-answer"
		case code == 403 || code == 603 || code == 404:
			return "rejected"
		}
		return "failed"
	}
	answered = true
	if err := ep.Accept(leg.answer); err != nil {
		leg.hangup(`SIP;cause=488;text="Not Acceptable Here"`)
		return "failed"
	}
	s := served{uri: target, key: t.Key(target), reg: true}
	c := &Call{t: t, d: leg, ep: ep, Served: s, Caller: t.callerNumber(target), Dialled: o.Number, App: o.App,
		callerKey: t.callerNumber(target), kind: "mobile", access: "unknown"}
	if t.AccountNumber(s.key) != "" {
		c.kind = "voice"
	}
	c.Ctx, c.cancel = context.WithCancel(context.Background())
	c.key = calls.Key("tas", leg.callID, leg.id)
	t.Calls.Start(&calls.Call{Key: c.key, CallID: leg.callID, Function: "tas", Leg: "app", Caller: o.CallerID, Callee: appCallee(o.App, s.key)})
	t.Calls.Answer(c.key, "")
	leg.whenEnded(func(by string) {
		c.cancel()
		who := "network"
		if by == "remote" {
			who = "callee"
		}
		t.Calls.End(c.key, 200, "", who)
	})
	t.Emit("tas.app", "tas", s.key, "Call placed by "+o.App+" was answered", nil)
	// The application runs on its own. A panic in it ends this call only:
	// logged with its stack and counted (safe), and logged as the
	// application's; the call is hung up all the same, and a panic there
	// is contained as well.
	safe.Go(t.Log, "TAS call out "+o.App, func() {
		defer c.Hangup()
		defer safe.Handle(t.Log, "TAS application "+o.App, func(p any) {
			t.Log.Error("TAS application panic", "app", o.App, "panic", p)
		})
		if o.Run != nil {
			o.Run(c)
		}
	})
	handed = true
	return "answered"
}

// runScriptOn runs a script on a call that is already up.
func (t *TAS) runScriptOn(c *Call, name string, line scriptLine, command []string, extra map[string]string, set map[string]string) {
	facts := t.scriptFacts(nil, c.Served, c.Dialled, nil)
	facts["caller"], facts["caller_plus"] = strings.TrimPrefix(c.callerKey, "+"), c.callerKey
	facts["kind"], facts["access"] = c.kind, c.access
	vars := t.scriptVars(nil, c.Served, facts, extra)
	vars["caller_id_number"], vars["sip_from_user"], vars["ani"] = facts["caller"], facts["caller"], facts["caller"]
	for k, v := range set {
		vars[k] = v
	}
	sc, err := t.startScript(name, line, command, vars)
	if err != nil {
		t.Log.Warn("call script did not start", "script", name, "err", err)
		return
	}
	f, ok := sc.next(20*time.Second, c.Ctx.Done())
	if !ok {
		sc.stop()
		return
	}
	sc.serve(c, f)
}

// ---------------------------------------------------------------- FreeSWITCH event socket

// The event socket stand-in answers what programs written for FreeSWITCH
// ask of its event socket in order to place a call:
//
//	auth <password>
//	bgapi originate {origination_caller_id_number=130,originate_timeout=25,token=abc}sofia/internal/447700900123@host &lua(/path/script.lua callback)
//
// The subscriber is rung, and when they answer the script runs on the
// call with the variables of the originate. "api" waits for the answer;
// "bgapi" answers at once. status and show calls, channels and
// registrations (count, or as json) answer in FreeSWITCH's own layout with
// the application server's figures, so monitoring written for FreeSWITCH
// keeps reading them; reloadxml and global_getvar get plain answers.

func eventSocketPassword(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(b))
	if strings.HasPrefix(text, "<") {
		// A FreeSWITCH event_socket.conf.xml.
		dec := xml.NewDecoder(strings.NewReader(text))
		for {
			tok, err := dec.Token()
			if err != nil {
				return "", errors.New("no password param in " + path)
			}
			if el, ok := tok.(xml.StartElement); ok && el.Name.Local == "param" {
				var name, value string
				for _, a := range el.Attr {
					switch a.Name.Local {
					case "name":
						name = a.Value
					case "value":
						value = a.Value
					}
				}
				if name == "password" && value != "" {
					return value, nil
				}
			}
		}
	}
	if text == "" {
		return "", errors.New(path + " is empty")
	}
	return text, nil
}

// EventSocketAddr returns the bound event socket address after startup.
// An empty string means the stand-in did not start.
func (t *TAS) EventSocketAddr() string {
	if t.eventLn == nil {
		return ""
	}
	return t.eventLn.Addr().String()
}

// startEventSocket opens the stand-in, when configured.
func (t *TAS) startEventSocket() {
	es := t.Cfg().TAS.Scripts.EventSocket
	if es.Listen == "" {
		return
	}
	ln, err := net.Listen("tcp", es.Listen)
	if err != nil {
		t.Log.Error("event socket stand-in unavailable", "listen", es.Listen, "err", err)
		t.Emit("tas.script", "tas", es.Listen, "Event socket stand-in could not listen: "+err.Error(), nil)
		return
	}
	t.eventLn = ln
	t.Log.Info("event socket stand-in listening", "addr", ln.Addr().String())
	// Each connection is served on a goroutine of its own: a panic serving
	// one ends that connection only (closed by its deferred Close), logged
	// and counted, and the loop goes on taking the next.
	safe.Go(t.Log, "tas event socket", func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			safe.Go(t.Log, "tas event socket connection", func() { t.eventSocketConn(conn) })
		}
	})
}

func (t *TAS) eventSocketConn(conn net.Conn) {
	defer conn.Close()
	es := t.Cfg().TAS.Scripts.EventSocket
	password, err := eventSocketPassword(es.PasswordFile)
	if err != nil {
		t.Log.Warn("event socket stand-in: no password", "err", err)
		return
	}
	rd := bufio.NewReaderSize(conn, 16<<10)
	// A command is its lines up to an empty one.
	read := func() (string, bool) {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		var first string
		for n := 0; n < 64; n++ {
			line, err := rd.ReadString('\n')
			if err != nil {
				return "", false
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if first != "" {
					return first, true
				}
				continue
			}
			if first == "" {
				first = line
			}
		}
		return "", false
	}
	reply := func(text string) { fmt.Fprintf(conn, "Content-Type: command/reply\nReply-Text: %s\n\n", text) }
	body := func(text string) {
		fmt.Fprintf(conn, "Content-Type: api/response\nContent-Length: %d\n\n%s", len(text), text)
	}
	fmt.Fprint(conn, "Content-Type: auth/request\n\n")
	authed := false
	for {
		cmd, ok := read()
		if !ok {
			return
		}
		verb, rest, _ := strings.Cut(cmd, " ")
		rest = strings.TrimSpace(rest)
		switch {
		case verb == "auth":
			if subtle.ConstantTimeCompare([]byte(rest), []byte(password)) != 1 {
				reply("-ERR invalid")
				return
			}
			authed = true
			reply("+OK accepted")
		case !authed:
			reply("-ERR command not found")
			return
		case verb == "exit":
			reply("+OK bye")
			return
		case verb == "api":
			body(t.eventSocketAPI(rest, true))
		case verb == "bgapi":
			id := newUUID()
			safe.Go(t.Log, "tas event socket job", func() { t.eventSocketAPI(rest, false) })
			fmt.Fprintf(conn, "Content-Type: command/reply\nReply-Text: +OK Job-UUID: %s\nJob-UUID: %s\n\n", id, id)
		case verb == "event" || verb == "noevents" || verb == "nixevent" || verb == "filter" || verb == "linger" || verb == "nolinger":
			reply("+OK")
		default:
			reply("-ERR command not found")
		}
	}
}

// eventSocketAPI answers one API command.
func (t *TAS) eventSocketAPI(cmd string, wait bool) string {
	verb, rest, _ := strings.Cut(cmd, " ")
	rest = strings.TrimSpace(rest)
	switch verb {
	case "originate":
		o, name, command, set, err := t.parseOriginate(rest)
		if err != nil {
			t.Log.Warn("event socket stand-in: originate refused", "err", err)
			return "-ERR " + err.Error() + "\n"
		}
		es := t.Cfg().TAS.Scripts.EventSocket
		o.App = name
		o.Run = func(c *Call) { t.runScriptOn(c, name, eventSocketLine, command, es.Vars, set) }
		ctx, cancel := context.WithTimeout(context.Background(), o.Timeout+5*time.Second)
		defer cancel()
		status := t.CallOut(ctx, o)
		t.Emit("tas.script", "tas", t.Key(t.targetURI(o.Number)), "Call placed for "+name+": "+status, nil)
		if status == "answered" {
			return "+OK " + newUUID() + "\n"
		}
		return "-ERR " + map[string]string{"busy": "USER_BUSY", "no-answer": "NO_ANSWER", "rejected": "CALL_REJECTED"}[status] + "\n"
	case "uuid_exists", "uuid_kill":
		return t.ratingControl(verb, rest)
	case "show":
		if text, ok := t.freeswitchShow(rest); ok {
			return text
		}
	case "status":
		return t.freeswitchStatus(time.Now())
	case "reloadxml", "reload":
		return "+OK [Success]\n"
	case "global_getvar":
		switch rest {
		case "sound_prefix":
			return t.Cfg().TAS.Scripts.Sounds
		case "domain":
			return t.Cfg().IMS.Domain
		}
		return ""
	case "version":
		return "Hyperion IMS (FreeSWITCH event socket stand-in)\n"
	}
	_ = wait
	return "-ERR " + verb + " Command not found!\n"
}

// parseOriginate reads "{vars}sofia/profile/number@host &lua(script args)".
func (t *TAS) parseOriginate(s string) (callOut, string, []string, map[string]string, error) {
	es := t.Cfg().TAS.Scripts.EventSocket
	o := callOut{CallerID: es.CallerID, CallerName: es.CallerName, Timeout: 30 * time.Second}
	set := map[string]string{}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "{") {
		end := strings.Index(s, "}")
		if end < 0 {
			return o, "", nil, nil, errors.New("unterminated variables")
		}
		for _, kv := range strings.Split(s[1:end], ",") {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), "'")
			switch k {
			case "origination_caller_id_number":
				o.CallerID = v
			case "origination_caller_id_name":
				o.CallerName = strings.ReplaceAll(v, "_", " ")
			case "originate_timeout", "call_timeout", "leg_timeout":
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					o.Timeout = time.Duration(n) * time.Second
				}
			case "ignore_early_media", "absolute_codec_string", "codec_string", "hangup_after_bridge", "originate_retries":
			default:
				set[k] = v
			}
		}
		s = strings.TrimSpace(s[end+1:])
	}
	dial, app, _ := strings.Cut(s, " ")
	app = strings.TrimSpace(app)
	dial = strings.SplitN(dial, "|", 2)[0]
	user := dial
	if i := strings.LastIndex(user, "/"); i >= 0 {
		user = user[i+1:]
	}
	user, _, _ = strings.Cut(user, "@")
	user, _, _ = strings.Cut(user, ";")
	if !isDigits(strings.TrimPrefix(user, "+")) || len(user) < 3 || len(user) > 16 {
		return o, "", nil, nil, errors.New("INVALID_NUMBER_FORMAT")
	}
	o.Number = user
	if !strings.HasPrefix(app, "&lua(") || !strings.HasSuffix(app, ")") {
		return o, "", nil, nil, errors.New("only &lua(script) calls are placed")
	}
	args := strings.Fields(app[len("&lua(") : len(app)-1])
	if len(args) == 0 || len(es.Command) == 0 {
		return o, "", nil, nil, errors.New("no script, or no tas.scripts.event_socket.command to run it")
	}
	command := append(append([]string(nil), es.Command...), args...)
	return o, "call-out " + args[0], command, set, nil
}
