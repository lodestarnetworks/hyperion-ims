package tas

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
	"lodestarnetworks.co.uk/hyperion-ims/internal/proxy"
	"lodestarnetworks.co.uk/hyperion-ims/internal/safe"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
)

// Call scripts: a service number can hand its calls to a program that
// drives them over its standard input and output, one command a line
// (docs/SCRIPTS.md), the way Asterisk's AGI does. "hyperion-ims lua" is
// such a program: it runs a script written for FreeSWITCH's mod_lua, so
// the services a FreeSWITCH carried move over as they are.
//
//	TAS    hyperion-script 1
//	TAS    var <tab> name <tab> value          (one per variable)
//	TAS    start
//	script answer
//	TAS    ok
//	script collect <tab> /prompts/menu.wav <tab> max=1 <tab> timeout_ms=5000
//	TAS    ok <tab> digits=2
//
// Fields are separated by tabs; a backslash escapes a tab (\t), a line
// feed (\n), a carriage return (\r) and itself. Every command is answered
// with one line: ok, err, or gone once the caller has hung up.

func scriptEscape(s string) string {
	if !strings.ContainsAny(s, "\\\t\n\r") {
		return s
	}
	return strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r").Replace(s)
}

func scriptUnescape(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func scriptFields(line string) []string {
	parts := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
	for i := range parts {
		parts[i] = scriptUnescape(parts[i])
	}
	return parts
}

// options reads the key=value fields of a command.
func scriptOptions(fields []string) map[string]string {
	o := map[string]string{}
	for _, f := range fields {
		if k, v, ok := strings.Cut(f, "="); ok {
			o[k] = v
		}
	}
	return o
}

func optMS(o map[string]string, key string, def time.Duration) time.Duration {
	if v, err := strconv.ParseFloat(o[key], 64); err == nil && v > 0 {
		return time.Duration(v * float64(time.Millisecond))
	}
	return def
}

func optInt(o map[string]string, key string, def int) int {
	if v, err := strconv.Atoi(o[key]); err == nil {
		return v
	}
	return def
}

// scriptRun is a running script.
type scriptRun struct {
	t        *TAS
	name     string
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	output   []io.Closer   // its stdout and stderr
	lines    chan []string // its commands; closed when it ends
	quit     chan struct{} // closed by stop: nobody reads lines any more
	done     chan struct{} // the process has exited
	mu       sync.Mutex
	limit    *time.Timer
	limited  bool
	transfer string
	stopOnce sync.Once
}

var errScriptsBusy = errors.New("too many scripts running")

// ScriptsRunning is how many call script processes are running.
func (t *TAS) ScriptsRunning() int { return t.scripts.count() }

// scriptSlot takes a place for a running script of line (script_places.go),
// nil when it gets none. Each process holds its place until it is reaped,
// so calls arriving faster than their scripts end cannot start processes
// without bound.
func (t *TAS) scriptSlot(line scriptLine) *scriptPlace {
	total, reserve := t.Cfg().TAS.Scripts.Places()
	place, limit := t.scripts.take(line, total, reserve, time.Now())
	if place == nil {
		now := time.Now().UnixNano()
		if last := t.scriptsBusyLog.Load(); now-last > int64(10*time.Second) && t.scriptsBusyLog.CompareAndSwap(last, now) {
			t.Log.Warn("call script refused: too many running", "limit", limit, "number", line.key, "running", t.scripts.count(), "max_running", total)
		}
	}
	return place
}

var templateRe = regexp.MustCompile(`\{([a-z_0-9]+)(?::([^{}]*))?\}`)

// scriptExpand fills {name} and {name:a=X,b=Y} (X when the fact is a, Y
// when it is b, nothing otherwise) from the call's facts.
func scriptExpand(tmpl string, facts map[string]string) string {
	// Twice: a choice may hold a name, {kind:mobile={caller}}.
	for pass := 0; pass < 2 && strings.Contains(tmpl, "{"); pass++ {
		tmpl = templateRe.ReplaceAllStringFunc(tmpl, func(m string) string {
			sub := templateRe.FindStringSubmatch(m)
			v, known := facts[sub[1]]
			if !known {
				return m
			}
			if !strings.Contains(m, ":") {
				return v
			}
			for _, alt := range strings.Split(sub[2], ",") {
				if k, out, ok := strings.Cut(alt, "="); ok && k == v {
					return out
				}
			}
			return ""
		})
	}
	return tmpl
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// accessOf says whether the caller's own end of the call is IPv4 or IPv6:
// the address in the Via it wrote, else in its Contact.
func accessOf(m *sip.Message) string {
	vias := m.Values(sip.HdrVia)
	hosts := []string{}
	if len(vias) > 0 {
		if v, err := sip.ParseVia(vias[len(vias)-1]); err == nil {
			hosts = append(hosts, v.Host)
		}
	}
	if a, err := sip.ParseAddr(m.First(sip.HdrContact)); err == nil {
		hosts = append(hosts, a.URI.Host)
	}
	for _, h := range hosts {
		if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			if ip.Unmap().Is4() {
				return "ipv4"
			}
			return "ipv6"
		}
	}
	return "unknown"
}

// scriptFacts are what a script's command and variables may name.
func (t *TAS) scriptFacts(m *sip.Message, s served, dialled string, groups []string) map[string]string {
	caller := ""
	if m != nil {
		caller = t.Key(callerURI(m))
	}
	kind := "mobile"
	who := s.key
	if s.orig && caller != "" {
		who = caller
	}
	if t.AccountNumber(who) != "" {
		kind = "voice"
	}
	f := map[string]string{"caller": caller, "caller_plus": caller, "number": dialled, "kind": kind, "access": "unknown",
		"uuid": newUUID(), "call_id": "", "served": s.key}
	if isDigits(caller) {
		f["caller_plus"] = "+" + caller
	}
	if m != nil {
		f["call_id"] = m.CallID()
		f["access"] = accessOf(m)
	}
	for i, g := range groups {
		f[strconv.Itoa(i)] = g
	}
	return f
}

// scriptVars are the variables a script starts with: the names FreeSWITCH
// scripts read, a few of Hyperion's own, then the number's own (vars).
// Headers from the caller are not among them: a script trusts its
// variables.
func (t *TAS) scriptVars(m *sip.Message, s served, facts map[string]string, extra map[string]string) map[string]string {
	cfg := t.Cfg()
	v := map[string]string{
		"uuid": facts["uuid"], "call_uuid": facts["uuid"], "destination_number": facts["number"], "sip_to_user": facts["number"],
		"caller_id_number": facts["caller"], "sip_from_user": facts["caller"], "ani": facts["caller"], "sip_call_id": facts["call_id"],
		"hyperion_kind": facts["kind"], "hyperion_access": facts["access"], "hyperion_served_user": s.uri, "hyperion_number": s.key,
		"hyperion_direction":  map[bool]string{true: "originating", false: "terminating"}[s.orig],
		"global.sound_prefix": cfg.TAS.Scripts.Sounds, "global.domain": cfg.IMS.Domain, "domain_name": cfg.IMS.Domain,
	}
	if m != nil {
		if withheld(m) {
			v["privacy_hide_number"] = "true"
		}
		if m.Recv != nil {
			v["network_addr"] = m.Recv.Src.Addr().Unmap().String()
			v["sip_network_ip"] = v["network_addr"]
			v["sip_received_ip"] = v["network_addr"]
			v["sip_network_port"] = strconv.Itoa(int(m.Recv.Src.Port()))
			v["sip_received_port"] = v["sip_network_port"]
		}
	}
	for k, tmpl := range extra {
		v[k] = scriptExpand(tmpl, facts)
	}
	return v
}

// startScript starts the program for a number (line) and hands it its
// variables.
func (t *TAS) startScript(name string, line scriptLine, command []string, vars map[string]string) (*scriptRun, error) {
	if len(command) == 0 {
		return nil, errors.New("no command")
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HYPERION_SCRIPT=1"}
	for _, k := range []string{"TZ", "HYPERION_LUA"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	place := t.scriptSlot(line)
	if place == nil {
		return nil, errScriptsBusy
	}
	started := false
	defer func() {
		if !started {
			t.scripts.release(place)
		}
	}()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	started = true
	sc := &scriptRun{t: t, name: name, cmd: cmd, stdin: stdin, output: []io.Closer{stdout, stderr},
		lines: make(chan []string, 4), quit: make(chan struct{}), done: make(chan struct{})}
	var readers sync.WaitGroup
	readers.Add(2)
	safe.Go(t.Log, "tas script output", func() {
		defer readers.Done()
		defer close(sc.lines)
		rd := bufio.NewReaderSize(stdout, 64<<10)
		for {
			line, err := rd.ReadString('\n')
			if line = strings.TrimRight(line, "\r\n"); line != "" {
				select {
				case sc.lines <- scriptFields(line):
				case <-sc.quit:
					// Stopped, so nobody reads its commands: reading on to
					// the end lets the process exit and be reaped.
				}
			}
			if err != nil {
				return
			}
		}
	})
	safe.Go(t.Log, "tas script errors", func() {
		defer readers.Done()
		rd := bufio.NewScanner(stderr)
		rd.Buffer(make([]byte, 0, 4096), 64<<10)
		for n := 0; rd.Scan(); n++ {
			line := rd.Text()
			switch {
			case n > 200:
			case strings.HasPrefix(line, "[ERR") || strings.HasPrefix(line, "[CRIT") || strings.HasPrefix(line, "lua:"):
				t.Log.Warn("call script", "script", name, "says", line)
			default:
				t.Log.Debug("call script", "script", name, "says", line)
			}
		}
	})
	safe.Go(t.Log, "tas script reaper", func() {
		readers.Wait()
		_ = cmd.Wait()
		t.scripts.release(place)
		close(sc.done)
	})
	var b strings.Builder
	b.WriteString("hyperion-script 1\n")
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("var\t" + scriptEscape(k) + "\t" + scriptEscape(vars[k]) + "\n")
	}
	b.WriteString("start\n")
	if _, err := io.WriteString(stdin, b.String()); err != nil {
		sc.stop()
		return nil, err
	}
	return sc, nil
}

// reply answers a command.
func (sc *scriptRun) reply(status string, kv ...string) {
	var b strings.Builder
	b.WriteString(status)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString("\t" + kv[i] + "=" + scriptEscape(kv[i+1]))
	}
	if len(kv)%2 == 1 {
		b.WriteString("\t" + scriptEscape(kv[len(kv)-1]))
	}
	b.WriteByte('\n')
	_, _ = io.WriteString(sc.stdin, b.String())
}

// stop ends the program: its input closes, then it is told to end, then
// it is killed.
func (sc *scriptRun) stop() {
	sc.stopOnce.Do(func() {
		close(sc.quit)
		sc.mu.Lock()
		if sc.limit != nil {
			sc.limit.Stop()
		}
		sc.mu.Unlock()
		_ = sc.stdin.Close()
		safe.Go(sc.t.Log, "tas script stop", func() {
			select {
			case <-sc.done:
				return
			case <-time.After(2 * time.Second):
			}
			// Through sudo the program runs as another user: the signal
			// reaches it by way of sudo, which passes it on.
			_ = sc.cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-sc.done:
				return
			case <-time.After(3 * time.Second):
				_ = syscall.Kill(-sc.cmd.Process.Pid, syscall.SIGKILL)
				_ = sc.cmd.Process.Kill()
			}
			select {
			case <-sc.done:
			case <-time.After(2 * time.Second):
				// Something that left its process group still holds the
				// output open: closing it ends the readers, so the
				// process is reaped.
				for _, c := range sc.output {
					_ = c.Close()
				}
			}
		})
	})
}

// next waits for the script's next command. ok is false when it has
// ended, the wait is over or cancel closes.
func (sc *scriptRun) next(wait time.Duration, cancel <-chan struct{}) ([]string, bool) {
	var timer <-chan time.Time
	if wait > 0 {
		tm := time.NewTimer(wait)
		defer tm.Stop()
		timer = tm.C
	}
	select {
	case f, ok := <-sc.lines:
		return f, ok
	case <-timer:
		return nil, false
	case <-cancel:
		return nil, false
	}
}

// scriptCommand is a script number's program with the call's facts filled
// in.
func scriptCommand(command []string, facts map[string]string) []string {
	out := make([]string, len(command))
	for i, a := range command {
		if i == 0 {
			out[i] = a
			continue
		}
		out[i] = scriptExpand(a, facts)
	}
	return out
}

// rejectCode is the status a script refuses a call with.
func rejectCode(v string) int {
	code, _ := strconv.Atoi(v)
	if code < 400 || code > 699 {
		return 480
	}
	return code
}

// scriptCall runs a script number. Until the script answers (or plays
// something, which answers), it may reject the call.
func (t *TAS) scriptCall(r *proxy.Request, s served, n config.ServiceNumber, dialled string) {
	var groups []string
	if re, ok := strings.CutPrefix(n.Number, "re:"); ok {
		if v, ok := t.regexps.Load(re); ok {
			groups = v.(*regexp.Regexp).FindStringSubmatch(dialled)
		}
	}
	facts := t.scriptFacts(r.In, s, dialled, groups)
	name := n.Name
	if name == "" {
		name = "script " + dialled
	}
	sc, err := t.startScript(name, lineOf(n), scriptCommand(n.Command, facts), t.scriptVars(r.In, s, facts, n.Vars))
	if err != nil {
		t.Log.Warn("call script did not start", "script", name, "err", err)
		t.Emit("tas.script", "tas", s.key, "Script for "+dialled+" did not start: "+err.Error(), nil)
		r.Reply(503, "Service Unavailable (application)", nil)
		return
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		f, ok := sc.next(time.Until(deadline), r.Ctx.Done())
		if !ok {
			sc.stop()
			if r.Replied() == 0 {
				r.Reply(503, "Service Unavailable (application)", nil)
			}
			return
		}
		switch f[0] {
		case "ring":
			r.Send(r.Response(180, "Ringing"))
			sc.reply("ok")
		case "reject", "hangup":
			code := 480
			if f[0] == "reject" && len(f) > 1 {
				code = rejectCode(f[1])
			}
			r.Reply(code, "", nil)
			sc.reply("ok")
			sc.stop()
			return
		case "get":
			sc.reply("ok", "value", map[bool]string{true: "1", false: "0"}[r.Ctx.Err() == nil])
		case "limit", "flush":
			sc.reply("ok")
		default:
			first := f
			// The process ends with the call, and also when the call is
			// never answered (startAppOr's abort).
			t.startAppOr(r, s, name, nil, func(c *Call) { sc.serve(c, first) }, sc.stop)
			return
		}
	}
}

// hangUpAfter hangs c up once d has passed, as time.AfterFunc(d, c.Hangup)
// does: a script's time limits. A panic in the hang-up (in an end hook,
// say) ends this callback only, logged and counted, not the process; the
// call's application sees the call end all the same (Hangup).
func (t *TAS) hangUpAfter(d time.Duration, c *Call) *time.Timer {
	return time.AfterFunc(d, func() {
		defer safe.Recover(t.Log, "tas script time limit")
		c.Hangup()
	})
}

// serve carries out the script's commands on an answered call, then (when
// the script asked for it) hands the call to another service.
func (sc *scriptRun) serve(c *Call, first []string) {
	t := sc.t
	defer sc.stop()
	maxCall := t.hangUpAfter(t.Cfg().TAS.Scripts.MaxCall.Duration, c)
	defer maxCall.Stop()
	if first != nil {
		sc.handle(c, first)
	}
	var goneAt time.Time
	for {
		var f []string
		var ok bool
		if c.Alive() {
			f, ok = sc.next(0, c.Ctx.Done())
			if !ok && !c.Alive() {
				continue // the caller hung up while the script was busy
			}
		} else {
			// The caller has gone: the script may finish what it is doing
			// (settling a charge, say) within the grace period.
			if goneAt.IsZero() {
				goneAt = time.Now()
			}
			left := t.Cfg().TAS.Scripts.Grace.Duration - time.Since(goneAt)
			if left <= 0 {
				break
			}
			f, ok = sc.next(left, nil)
		}
		if !ok {
			break
		}
		sc.handle(c, f)
	}
	sc.mu.Lock()
	dest := sc.transfer
	sc.mu.Unlock()
	if dest != "" && c.Alive() {
		t.runService(c, dest)
	}
}

func digitsIn(set string, d rune) bool {
	return set == "any" || (set != "none" && strings.ContainsRune(set, d))
}

// meter counts what a source has played.
type meter struct {
	src  mrf.Source
	n    int64
	rate int
}

func (m *meter) Read(pcm []int16, rate int) int {
	n := m.src.Read(pcm, rate)
	m.n += int64(n)
	m.rate = rate
	return n
}

func (m *meter) played() time.Duration {
	if m.rate == 0 {
		return 0
	}
	return time.Duration(m.n) * time.Second / time.Duration(m.rate)
}

// play plays a source until it ends ("done"), a digit in stop is pressed
// ("digit"), max has passed ("timeout") or the caller hangs up ("gone").
// Digits are left for a later collect when nothing stops the playing.
func (sc *scriptRun) play(c *Call, src mrf.Source, stop string, max time.Duration) (string, rune, time.Duration) {
	if stream, ok := src.(*radioSource); ok {
		defer stream.close()
	}
	if src == nil || !c.Alive() {
		return map[bool]string{true: "done", false: "gone"}[c.Alive()], 0, 0
	}
	m := &meter{src: src}
	done := c.ep.Play(m)
	var limit <-chan time.Time
	if max > 0 {
		tm := time.NewTimer(max)
		defer tm.Stop()
		limit = tm.C
	}
	var digits <-chan rune
	if stop != "" && stop != "none" {
		digits = c.ep.Digits()
	}
	for {
		select {
		case d := <-digits:
			if digitsIn(stop, d) {
				c.ep.Stop()
				return "digit", d, m.played()
			}
		case <-done:
			return "done", 0, m.played()
		case <-limit:
			c.ep.Stop()
			return "timeout", 0, m.played()
		case <-c.Ctx.Done():
			c.ep.Stop()
			return "gone", 0, m.played()
		}
	}
}

// skip discards the start of a source.
func skip(src mrf.Source, d time.Duration, rate int) {
	if d <= 0 || src == nil {
		return
	}
	left := int(d * time.Duration(rate) / time.Second)
	buf := make([]int16, 1600)
	for left > 0 {
		want := len(buf)
		if left < want {
			want = left
		}
		n := src.Read(buf[:want], rate)
		left -= n
		if n < want {
			return
		}
	}
}

// handle carries out one command and answers it.
func (sc *scriptRun) handle(c *Call, f []string) {
	t := sc.t
	arg := ""
	if len(f) > 1 {
		arg = f[1]
	}
	gone := func() bool {
		if c.Alive() {
			return false
		}
		sc.reply("gone")
		return true
	}
	switch f[0] {
	case "answer", "ring":
		if !gone() {
			sc.reply("ok")
		}
	case "get":
		switch arg {
		case "alive":
			sc.reply("ok", "value", map[bool]string{true: "1", false: "0"}[c.Alive()])
		case "codec":
			sc.reply("ok", "value", c.ep.Codec())
		default:
			sc.reply("ok", "value", "")
		}
	case "log":
		if len(f) > 2 {
			t.Log.Info("call script", "script", sc.name, "level", arg, "says", f[2])
		}
		sc.reply("ok")
	case "flush":
		c.ep.FlushDigits()
		sc.reply("ok")
	case "limit":
		secs, _ := strconv.Atoi(arg)
		if secs > 0 {
			sc.mu.Lock()
			if sc.limit != nil {
				sc.limit.Stop()
			}
			sc.limit = t.hangUpAfter(time.Duration(secs)*time.Second, c)
			sc.mu.Unlock()
		}
		sc.reply("ok")
	case "hangup", "reject":
		c.Hangup()
		sc.reply("ok")
	case "sleep":
		if gone() {
			return
		}
		ms, _ := strconv.Atoi(arg)
		if ms > 0 {
			_ = c.Pause(time.Duration(ms) * time.Millisecond)
		}
		if !gone() {
			sc.reply("ok")
		}
	case "play":
		if gone() {
			return
		}
		o := scriptOptions(f[2:])
		src, err := t.scriptPlaybackSource(c, arg)
		if err != nil {
			t.Log.Warn("call script: cannot play", "script", sc.name, "file", arg, "err", err)
			sc.reply("err", err.Error())
			return
		}
		skip(src, optMS(o, "offset_ms", 0), c.ep.Rate())
		stop := o["stop"]
		result, d, played := sc.play(c, src, stop, optMS(o, "max_ms", 0))
		if result == "gone" {
			sc.reply("gone")
			return
		}
		kv := []string{"result", result, "played_ms", strconv.FormatInt(played.Milliseconds(), 10)}
		if d != 0 {
			kv = append(kv, "digit", string(d))
		}
		sc.reply("ok", kv...)
	case "collect":
		if gone() {
			return
		}
		digits, term, alive := sc.collect(c, arg, scriptOptions(f[2:]))
		if !alive {
			sc.reply("gone")
			return
		}
		sc.reply("ok", "digits", digits, "terminator", term)
	case "say":
		if gone() {
			return
		}
		o := scriptOptions(f[2:])
		text := strings.TrimSpace(arg)
		method := strings.ToLower(o["method"])
		kind := strings.ToLower(o["type"])
		if isDigits(text) && (method == "iterated" || kind == "name_spelled" || kind == "telephone_number" || kind == "digits") {
			text = Spell(text)
		}
		if text != "" {
			_ = c.Say(text)
		}
		if !gone() {
			sc.reply("ok")
		}
	case "record":
		if gone() {
			return
		}
		o := scriptOptions(f[1:])
		finish := o["terminators"]
		if finish == "none" {
			finish = ""
		}
		a := c.recordUntil(optMS(o, "max_ms", time.Minute), finish, optMS(o, "silence_ms", 0))
		var wav []byte
		if len(a.PCM) > 0 {
			wav = a.WAV()
		}
		kv := []string{"ms", strconv.FormatInt(a.Duration().Milliseconds(), 10), "bytes", strconv.Itoa(len(wav))}
		if !c.Alive() {
			kv = append(kv, "gone", "1")
		}
		sc.reply("ok", kv...)
		if len(wav) > 0 {
			_, _ = sc.stdin.Write(wav)
		}
	case "dial":
		if gone() {
			return
		}
		o := scriptOptions(f[2:])
		d := dialOptions{Target: arg, CallerID: o["caller_id"], CallerName: o["caller_name"], Hidden: o["privacy"] == "1",
			Timeout: time.Duration(optInt(o, "timeout", 60)) * time.Second, Max: time.Duration(optInt(o, "max_seconds", 0)) * time.Second}
		if d.Timeout <= 0 || d.Timeout > 10*time.Minute {
			d.Timeout = time.Minute
		}
		if spec := o["ringback"]; spec != "" {
			if src, err := t.scriptSource(c, spec); err == nil {
				d.Music = limit(src, time.Hour)
			}
		}
		for _, field := range f[2:] {
			if h, ok := strings.CutPrefix(field, "header:"); ok {
				if name, val, ok := strings.Cut(h, "="); ok && strings.HasPrefix(strings.ToLower(name), "x-") {
					d.Extra = append(d.Extra, sip.Header{Name: sip.CanonicalName(name), Value: val})
				}
			}
		}
		switch o["to"] {
		case "subscriber":
			d.Direct = true
		case "out":
		default: // auto: a subscriber of this node is rung as the network
			key := t.Key(t.targetURI(arg))
			// (also the subscriber an incoming script answered for: its
			// call to that number must not come back to it).
			d.Direct = key == c.Served.key || t.AccountNumber(key) != ""
			if !d.Direct {
				class := t.Routing().Classify(sip.MethodInvite, key)
				if code, _ := class.Rejection(); code != 0 {
					result := "failed"
					if code == 480 {
						result = "no-answer"
					}
					sc.reply("ok", "result", result, "seconds", "0")
					return
				}
				d.Direct = class.Local()
			}
		}
		status, dur, ended := c.dialWith(d)
		kv := []string{"result", status, "seconds", strconv.Itoa(int(dur.Round(time.Second) / time.Second))}
		if ended != "" {
			kv = append(kv, "ended", ended)
		}
		if !c.Alive() {
			sc.reply("gone", kv...)
			return
		}
		sc.reply("ok", kv...)
	case "transfer":
		if gone() {
			return
		}
		if _, ok := t.serviceNumber(arg, c.callerKey); !ok || arg == "" {
			sc.reply("err", "no such service number")
			return
		}
		sc.mu.Lock()
		sc.transfer = arg
		sc.mu.Unlock()
		sc.reply("ok")
	default:
		sc.reply("err", "unknown command "+f[0])
	}
}

// collect plays a prompt and gathers digits the way FreeSWITCH's
// playAndGetDigits does: up to tries rounds; in each the prompt stops at
// the first key, digits are taken until max of them, a terminator, or
// silence for timeout (digit_timeout between digits); the result counts
// when it has min digits and matches regex, else "invalid" plays and the
// next round starts.
func (sc *scriptRun) collect(c *Call, spec string, o map[string]string) (string, string, bool) {
	t := sc.t
	min, max, tries := optInt(o, "min", 0), optInt(o, "max", 1), optInt(o, "tries", 1)
	if max < 1 {
		max = 1
	}
	if tries < 1 {
		tries = 1
	}
	timeout := optMS(o, "timeout_ms", 5*time.Second)
	between := optMS(o, "digit_timeout_ms", timeout)
	terms := o["terminators"]
	var re *regexp.Regexp
	if o["regex"] != "" {
		re, _ = regexp.Compile(o["regex"])
	}
	for try := 0; try < tries; try++ {
		var got []rune
		term := ""
		if spec != "" {
			src, err := t.scriptPlaybackSource(c, spec)
			if err != nil {
				t.Log.Warn("call script: cannot play", "script", sc.name, "file", spec, "err", err)
			} else {
				result, d, _ := sc.play(c, src, "any", optMS(o, "max_ms", 0))
				switch {
				case result == "gone":
					return "", "", false
				case result == "digit" && strings.ContainsRune(terms, d):
					term = string(d)
				case result == "digit":
					got = append(got, d)
				}
			}
		}
		wait := timeout
		if len(got) > 0 {
			wait = between
		}
		for term == "" && len(got) < max && c.Alive() {
			d := c.WaitDigit(wait)
			if d == 0 {
				break
			}
			if strings.ContainsRune(terms, d) {
				term = string(d)
				break
			}
			got = append(got, d)
			wait = between
		}
		if !c.Alive() {
			return "", "", false
		}
		digits := string(got)
		if len(got) >= min && (re == nil || re.MatchString(digits)) {
			return digits, term, true
		}
		if bad := o["invalid"]; bad != "" && try+1 < tries {
			if src, err := t.scriptSource(c, bad); err == nil {
				if result, _, _ := sc.play(c, src, "none", 0); result == "gone" {
					return "", "", false
				}
			}
		}
	}
	return "", "", true
}

// ---------------------------------------------------------------- what scripts play

// scriptSource turns what a script names into audio: a WAV file, or the
// forms FreeSWITCH scripts use:
//
//	tone_stream://%(1000,0,440)       a tone (mrf.ToneStream)
//	silence_stream://2000             silence, in milliseconds
//	file_string://a.wav!b.wav         one after another
//	local_stream://name               a directory of music (tas.scripts.streams)
//	digits/7.wav                      a file of the sound set (tas.scripts.sounds)
func (t *TAS) scriptSource(c *Call, spec string) (mrf.Source, error) {
	spec = strings.TrimSpace(spec)
	cfg := t.Cfg().TAS.Scripts
	switch {
	case spec == "":
		return mrf.Silence(0), nil
	case strings.HasPrefix(spec, "tone_stream://"):
		if src, ok := mrf.ToneStream(spec); ok {
			return limit(src, time.Hour), nil
		}
		return nil, fmt.Errorf("unreadable tone %q", spec)
	case strings.HasPrefix(spec, "tone:"):
		if src, ok := mrf.Tone(spec); ok {
			return limit(src, time.Hour), nil
		}
		return nil, fmt.Errorf("unknown tone %q", spec)
	case strings.HasPrefix(spec, "silence_stream://"):
		ms, err := strconv.Atoi(strings.TrimPrefix(spec, "silence_stream://"))
		if err != nil {
			return nil, fmt.Errorf("unreadable silence %q", spec)
		}
		if ms < 0 || ms > 3_600_000 {
			ms = 3_600_000
		}
		return mrf.Silence(time.Duration(ms) * time.Millisecond), nil
	case strings.HasPrefix(spec, "file_string://"):
		var parts []mrf.Source
		for _, p := range strings.Split(strings.TrimPrefix(spec, "file_string://"), "!") {
			if p = strings.TrimSpace(p); p == "" {
				continue
			}
			src, err := t.scriptSource(c, p)
			if err != nil {
				return nil, err
			}
			parts = append(parts, src)
		}
		return mrf.Sequence(parts...), nil
	case strings.HasPrefix(spec, "local_stream://"):
		name := strings.TrimPrefix(spec, "local_stream://")
		dir := cfg.Streams[name]
		if dir == "" {
			return nil, fmt.Errorf("no music stream %q (tas.scripts.streams)", name)
		}
		files := wavFiles(filepath.Join(dir, strconv.Itoa(c.ep.Rate())))
		if len(files) == 0 {
			files = wavFiles(dir)
		}
		if len(files) == 0 {
			return nil, fmt.Errorf("music stream %q has no WAV files in %s", name, dir)
		}
		return limit(&streamSource{t: t, files: files, at: int(time.Now().UnixNano() % int64(len(files)))}, 4*time.Hour), nil
	case strings.Contains(spec, "://"):
		return nil, fmt.Errorf("%s is not something Hyperion plays", spec[:strings.Index(spec, "://")+3])
	}
	path := spec
	if !filepath.IsAbs(path) {
		if cfg.Sounds == "" {
			return nil, fmt.Errorf("%s: no sound set (tas.scripts.sounds)", spec)
		}
		// FreeSWITCH keeps each sample rate of a sound in its own
		// directory: digits/7.wav is digits/16000/7.wav.
		dir, file := filepath.Split(path)
		path = ""
		for _, rate := range []int{c.ep.Rate(), 16000, 8000, 32000, 48000} {
			p := filepath.Join(cfg.Sounds, dir, strconv.Itoa(rate), file)
			if _, err := os.Stat(p); err == nil {
				path = p
				break
			}
		}
		if path == "" {
			path = filepath.Join(cfg.Sounds, spec)
		}
	}
	a, err := t.scriptAudio(path)
	if err != nil {
		return nil, err
	}
	return mrf.Clip(a), nil
}

func wavFiles(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(filepath.Ext(e.Name()), ".wav") {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// streamSource plays a directory's files one after another, for ever.
type streamSource struct {
	t     *TAS
	files []string
	at    int
	cur   mrf.Source
}

func (s *streamSource) Read(pcm []int16, rate int) int {
	n := 0
	for failed := 0; n < len(pcm) && failed < len(s.files); {
		if s.cur == nil {
			a, err := s.t.scriptAudio(s.files[s.at%len(s.files)])
			s.at++
			if err != nil || len(a.PCM) == 0 {
				failed++
				continue
			}
			s.cur = mrf.Clip(a)
		}
		got := s.cur.Read(pcm[n:], rate)
		n += got
		if n < len(pcm) {
			s.cur = nil
		}
		if got > 0 {
			failed = 0
		}
	}
	return n
}

// audioCache keeps recently played files (prompts are played over and
// over), up to a total size.
type audioCache struct {
	mu    sync.Mutex
	items map[string]cachedAudio
	order []string
	size  int
}

type cachedAudio struct {
	a     mrf.Audio
	mtime time.Time
	bytes int64
}

const audioCacheMax = 96 << 20 // samples held, in bytes

// scriptAudio loads a WAV file a script may play.
func (t *TAS) scriptAudio(path string) (mrf.Audio, error) {
	path = filepath.Clean(path)
	for from, to := range t.Cfg().TAS.Scripts.Map {
		from = filepath.Clean(from)
		if path == from || strings.HasPrefix(path, from+string(filepath.Separator)) {
			path = filepath.Join(to, strings.TrimPrefix(path, from))
			break
		}
	}
	if allow := t.Cfg().TAS.Scripts.Allow; len(allow) > 0 {
		ok := false
		for _, dir := range allow {
			dir = filepath.Clean(dir)
			ok = ok || path == dir || strings.HasPrefix(path, dir+string(filepath.Separator))
		}
		if !ok {
			return mrf.Audio{}, fmt.Errorf("%s is outside the directories scripts may play from (tas.scripts.allow)", path)
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		return mrf.Audio{}, err
	}
	c := &t.audio
	c.mu.Lock()
	if it, ok := c.items[path]; ok && it.mtime.Equal(st.ModTime()) && it.bytes == st.Size() {
		c.mu.Unlock()
		return it.a, nil
	}
	c.mu.Unlock()
	a, err := mrf.LoadWAV(path)
	if err != nil {
		return mrf.Audio{}, fmt.Errorf("%s: %w", path, err)
	}
	if size := len(a.PCM) * 2; size <= audioCacheMax/8 {
		c.mu.Lock()
		if c.items == nil {
			c.items = map[string]cachedAudio{}
		}
		if old, ok := c.items[path]; ok {
			c.size -= len(old.a.PCM) * 2
		} else {
			c.order = append(c.order, path)
		}
		c.items[path] = cachedAudio{a: a, mtime: st.ModTime(), bytes: st.Size()}
		c.size += size
		for c.size > audioCacheMax && len(c.order) > 1 {
			first := c.order[0]
			c.order = c.order[1:]
			if first == path {
				c.order = append(c.order, first)
				continue
			}
			c.size -= len(c.items[first].a.PCM) * 2
			delete(c.items, first)
		}
		c.mu.Unlock()
	}
	return a, nil
}

// ---------------------------------------------------------------- handing a call on

// runService runs another service number's application on a call that is
// already answered (a script's transfer).
func (t *TAS) runService(c *Call, dest string) {
	n, ok := t.serviceNumber(dest, c.callerKey)
	if !ok {
		return
	}
	c.Dialled = dest
	t.Emit("tas.app", "tas", c.Served.key, "Call handed to "+dest+" ("+n.App+")", nil)
	switch n.App {
	case "voicemail":
		t.voicemailApp(c)
	case "script":
		var groups []string
		if re, ok := strings.CutPrefix(n.Number, "re:"); ok {
			if v, ok := t.regexps.Load(re); ok {
				groups = v.(*regexp.Regexp).FindStringSubmatch(dest)
			}
		}
		facts := t.scriptFacts(nil, c.Served, dest, groups)
		facts["caller"], facts["caller_plus"] = strings.TrimPrefix(c.callerKey, "+"), c.callerKey
		facts["kind"], facts["access"] = c.kind, c.access
		name := n.Name
		if name == "" {
			name = "script " + dest
		}
		t.runScriptOn(c, name, lineOf(n), scriptCommand(n.Command, facts), n.Vars, nil)
	case "webhook", "reject":
		_ = c.Say("Sorry, this service is not available.")
	default:
		t.builtin(n)(c)
	}
}
