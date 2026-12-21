package app

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/luarun"
	"lodestarnetworks.co.uk/hyperion-ims/internal/media/codec"
	"lodestarnetworks.co.uk/hyperion-ims/internal/sip"
	"lodestarnetworks.co.uk/hyperion-ims/internal/ua"
)

// TestMain lets the test binary stand in for "hyperion-ims lua": a script
// number's command names it with "hx-lua" first.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "hx-lua" {
		if err := luarun.RunSession(os.Args[2], os.Args[3:]); err != nil {
			fmt.Fprintln(os.Stderr, "lua:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func waitFile(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil && strings.HasSuffix(string(b), "\n") {
			return string(b)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s was not written", path)
	return ""
}

// TestScriptProtocol: a program drives a call over its standard input and
// output: it answers, plays, collects the digits the caller keys and
// hangs up. No Lua is involved.
func TestScriptProtocol(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "ivr.sh")
	if err := os.WriteFile(script, []byte(`#!/bin/sh
tab=$(printf '\t')
vars=""
while IFS= read -r line; do
  [ "$line" = start ] && break
  vars="$vars|$line"
done
printf 'answer\n'; IFS= read -r r1
printf 'play\ttone_stream://%%(300,0,440)\tstop=none\n'; IFS= read -r r2
printf 'collect\t\tmax=2\ttimeout_ms=5000\n'; IFS= read -r r3
printf 'nonsense\n'; IFS= read -r r4
printf 'hangup\n'; IFS= read -r r5
printf '%s\n%s\n%s\n%s\n%s\n%s\n' "$r1" "$r2" "$r3" "$r4" "$1" "$vars" > "$2.tmp"
mv "$2.tmp" "$2"
`), 0o755); err != nil {
		t.Fatal(err)
	}
	_, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: `re:^7(\d\d)$`, App: "script", Command: []string{"/bin/sh", script, "{1}-{kind}-{caller}", out},
			Vars: map[string]string{"sip_h_X-Test-User": "{caller}", "port": "{kind:mobile=6060,voice=6070}"}}}
	})
	alice, aliceRTP := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "sip:742@"+testDomain+";user=phone")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	media := sdpTarget(t, res.Body)
	time.Sleep(700 * time.Millisecond) // the tone
	var seq uint16
	sendDigit(aliceRTP, media, '4', &seq, 1000)
	sendDigit(aliceRTP, media, '2', &seq, 3000)
	waitEnded(t, "script hang-up", dlg.Ended, 10*time.Second)
	got := strings.Split(waitFile(t, out), "\n")
	if got[0] != "ok" || !strings.HasPrefix(got[1], "ok\tresult=done\tplayed_ms=") || got[2] != "ok\tdigits=42\tterminator=" ||
		!strings.HasPrefix(got[3], "err\t") {
		t.Fatalf("answers: %q", got[:4])
	}
	if got[4] != "42-mobile-"+alicePhone {
		t.Fatalf("command argument: %q", got[4])
	}
	vars := got[5]
	for _, want := range []string{"|var\tdestination_number\t742", "|var\tsip_from_user\t" + alicePhone, "|var\tsip_h_X-Test-User\t" + alicePhone,
		"|var\tport\t6060", "|var\thyperion_kind\tmobile", "|var\thyperion_access\tipv4", "|var\tnetwork_addr\t127.0.0.1"} {
		if !strings.Contains(vars, want) {
			t.Fatalf("variables lack %q:\n%s", want, strings.ReplaceAll(vars, "|", "\n"))
		}
	}
}

func needLua(t *testing.T) {
	t.Helper()
	if !luarun.Available() {
		t.Skip("no Lua library on this host")
	}
}

// TestScriptLua: a script written for FreeSWITCH's mod_lua runs as it is.
// It refuses one number before answering; on another it asks for two
// digits, asks again after too few, reads its variables and arguments,
// and hands the call to another service number.
func TestScriptLua(t *testing.T) {
	needLua(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "service.lua")
	if err := os.WriteFile(script, []byte(`
local route = argv[1]
if route == '99' then session:hangup('USER_BUSY') return end
local owner = session:getVariable('sip_h_X-Lodestar-Live-User') or ''
if session:getVariable('network_addr') ~= '127.0.0.1' or not owner:match('^%d+$') then session:hangup('CALL_REJECTED') return end
session:answer()
session:setVariable('playback_terminators', 'none')
session:execute('sched_hangup', '+3600 NORMAL_CLEARING')
local digits = session:playAndGetDigits(2, 2, 2, 2500, '#', 'tone_stream://%(200,0,440)', 'tone_stream://%(150,0,300)', '^[0-9]+$')
local played = session:streamFile('file_string://silence_stream://100!tone_stream://v=-20;%(100,0,660)')
local f = io.open(session:getVariable('out') .. '.tmp', 'w')
f:write(table.concat({ route, owner, session:getVariable('sip_h_X-Lodestar-Live-Kind'), digits, tostring(played),
  tostring(#session:get_uuid()), tostring(session:ready()), tostring(session:getVariable('missing')) }, ' '), '\n')
f:close()
os.rename(session:getVariable('out') .. '.tmp', session:getVariable('out'))
session:setAutoHangup(false)
session:transfer('7001', 'XML', 'public')
`), 0o644); err != nil {
		t.Fatal(err)
	}
	a, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{
			{Number: `re:^8(\d\d)$`, App: "script", Name: "Test service", Command: []string{os.Args[0], "hx-lua", script, "{1}"},
				Vars: map[string]string{"sip_h_X-Lodestar-Live-User": "{caller}", "sip_h_X-Lodestar-Live-Kind": "{kind}", "out": out}},
			{Number: "7001", App: "announcement", Tone: "beep"},
			{Number: `re:^\*([4-6][0-9][0-9])$`, App: "reject", Code: "$1"},
		}
	})
	alice, aliceRTP := newUE("001010000000001")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Refused before answering, with the script's cause.
	if _, res, err := alice.Call(ctx, "sip:899@"+testDomain+";user=phone"); err == nil || res == nil || res.StatusCode != 486 {
		t.Fatalf("a call the script refuses: %v %+v", err, res)
	}
	// A test line answering with the status dialled.
	if _, res, err := alice.Call(ctx, "sip:*503@"+testDomain+";user=phone"); err == nil || res == nil || res.StatusCode != 503 {
		t.Fatalf("the reject line: %v %+v", err, res)
	}
	dlg, res, err := alice.Call(ctx, "sip:812@"+testDomain+";user=phone")
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	media := sdpTarget(t, res.Body)
	var seq uint16
	time.Sleep(500 * time.Millisecond)
	sendDigit(aliceRTP, media, '7', &seq, 1000) // one digit, then '#': too few
	sendDigit(aliceRTP, media, '#', &seq, 3000)
	time.Sleep(900 * time.Millisecond) // the "invalid" tone and the prompt again
	sendDigit(aliceRTP, media, '4', &seq, 9000)
	sendDigit(aliceRTP, media, '2', &seq, 11000)
	got := strings.TrimSpace(waitFile(t, out))
	if want := "12 " + alicePhone + " mobile 42 1 36 true nil"; got != want {
		t.Fatalf("the script saw %q, want %q", got, want)
	}
	// Handed to 7001, which plays its tone and ends the call.
	waitEnded(t, "the service the call was handed to", dlg.Ended, 10*time.Second)
	handed := false
	for _, ev := range a.Events.Recent(50, "tas.app", "") {
		handed = handed || strings.Contains(ev.Text, "Call handed to 7001")
	}
	if !handed {
		t.Fatal("no event for the hand-over to 7001")
	}
}

// TestScriptIncoming: a subscriber's own number answered by a script
// first (a business line's welcome and queue): callers hear the script,
// which rings the subscriber's phones itself. That call of its own
// reaches the phones and not the script again, and shows the caller.
func TestScriptIncoming(t *testing.T) {
	needLua(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "welcome.lua")
	if err := os.WriteFile(script, []byte(`
session:setVariable('playback_terminators', 'none')
session:setVariable('ringback', 'tone_stream://%(400,200,400,450);loops=-1')
session:setVariable('hangup_after_bridge', 'true')
session:answer()
session:streamFile('tone_stream://%(200,0,440)')
session:setVariable('call_timeout', '10')
session:execute('bridge', 'sofia/internal/' .. session:getVariable('destination_number') .. '@192.0.2.3:6070;transport=udp')
local f = io.open(session:getVariable('out') .. '.tmp', 'w')
f:write(tostring(session:getVariable('originate_disposition')), ' ', tostring(session:getVariable('DIALSTATUS')), ' ',
  tostring(session:getVariable('hyperion_direction')), ' ', tostring(session:ready()), '\n')
f:close()
os.rename(session:getVariable('out') .. '.tmp', session:getVariable('out'))
`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: bobPhone, Incoming: true, App: "script", Name: "Welcome",
			Command: []string{os.Args[0], "hx-lua", script}, Vars: map[string]string{"out": out}}}
	})
	alice, _ := newUE("001010000000001")
	bob, _ := newUE("001010000000002")
	rang := make(chan *sip.Message, 4)
	bob.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41300) })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dlg, res, err := alice.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	var inv *sip.Message
	select {
	case inv = <-rang:
	case <-time.After(5 * time.Second):
		t.Fatal("the script's call did not ring the phone")
	}
	if from := inv.Get(sip.HdrFrom) + " " + inv.Get(sip.HdrPAssertedIdentity); !strings.Contains(from, alicePhone) {
		t.Fatalf("the phone is shown %q, not the caller", from)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := alice.Hangup(ctx, dlg); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(waitFile(t, out)); got != "call accepted SUCCESS terminating false" {
		t.Fatalf("after the bridge the script saw %q", got)
	}
	select {
	case <-rang:
		t.Fatal("the phone rang twice")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestScriptCallOut: a program asks the event socket stand-in to ring a
// subscriber and run a script on the call, the way Lodestar Live's alarm
// service asks FreeSWITCH (bgapi originate ... &lua(script)).
func TestScriptCallOut(t *testing.T) {
	needLua(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	script := filepath.Join(dir, "callback.lua")
	if err := os.WriteFile(script, []byte(`
local token = session:getVariable('live_callback_token') or ''
session:setVariable('playback_terminators', 'none')
local played = session:streamFile('tone_stream://%(200,0,440)')
local f = io.open(session:getVariable('out') .. '.tmp', 'w')
f:write(token, ' ', tostring(argv[1]), ' ', tostring(played), ' ', tostring(session:getVariable('hyperion_kind')), ' ',
  tostring(session:getVariable('caller_id_number')), '\n')
f:close()
os.rename(session:getVariable('out') .. '.tmp', session:getVariable('out'))
session:hangup()
`), 0o644); err != nil {
		t.Fatal(err)
	}
	// The password comes from a FreeSWITCH event_socket.conf.xml.
	pwFile := filepath.Join(dir, "event_socket.conf.xml")
	if err := os.WriteFile(pwFile, []byte(`<configuration name="event_socket.conf"><settings>
  <param name="listen-port" value="8021"/><param name="password" value="s3cret-test"/></settings></configuration>`), 0o600); err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	_, newUE := startTAS(t, func(cfg *config.Config) {
		cfg.TAS.Scripts.EventSocket = config.EventSocket{Listen: addr, PasswordFile: pwFile,
			Command: []string{os.Args[0], "hx-lua"}, Vars: map[string]string{"out": out}}
	})
	alice, _ := newUE("001010000000001")
	rang := make(chan *sip.Message, 2)
	alice.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { rang <- inv; return 200, pcmaSDP(41300) })

	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("event socket: %v", err)
	}
	defer conn.Close()
	rd := bufio.NewReader(conn)
	frame := func() string {
		_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		var b strings.Builder
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				t.Fatalf("event socket read: %v (so far %q)", err, b.String())
			}
			if line == "\n" {
				return b.String()
			}
			b.WriteString(line)
		}
	}
	if got := frame(); !strings.Contains(got, "auth/request") {
		t.Fatalf("greeting: %q", got)
	}
	fmt.Fprint(conn, "auth wrong\n\n")
	if got := frame(); !strings.Contains(got, "-ERR") {
		t.Fatalf("a wrong password was answered %q", got)
	}
	conn.Close()
	conn, err = net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rd = bufio.NewReader(conn)
	frame()
	fmt.Fprint(conn, "auth s3cret-test\n\n")
	if got := frame(); !strings.Contains(got, "+OK accepted") {
		t.Fatalf("auth: %q", got)
	}
	// What monitoring written for FreeSWITCH asks: a body follows each
	// answer, as long as its Content-Length says.
	api := func(cmd string) string {
		t.Helper()
		fmt.Fprintf(conn, "api %s\n\n", cmd)
		head := frame()
		m := regexp.MustCompile(`Content-Length: (\d+)`).FindStringSubmatch(head)
		if !strings.Contains(head, "api/response") || m == nil {
			t.Fatalf("api %s: %q", cmd, head)
		}
		n, _ := strconv.Atoi(m[1])
		body := make([]byte, n)
		if _, err := io.ReadFull(rd, body); err != nil {
			t.Fatalf("api %s: body: %v", cmd, err)
		}
		return string(body)
	}
	status := api("status")
	for _, re := range []string{
		`(?m)^UP [0-9]+ years, [0-9]+ days, [0-9]+ hours, [0-9]+ minutes, [0-9]+ seconds, [0-9]+ milliseconds, [0-9]+ microseconds$`,
		`(?m)^[0-9]+ session\(s\) since startup$`,
		`(?m)^[0-9]+ session\(s\) - peak [0-9]+, last 5min [0-9]+\s*$`,
		`(?m)^[0-9.]+ session\(s\) per Sec out of max [0-9.]+, peak [0-9.]+, last 5min [0-9.]+\s*$`,
		`(?m)^[1-9][0-9]* session\(s\) max$`,
	} {
		if !regexp.MustCompile(re).MatchString(status) {
			t.Fatalf("status has no line like %s:\n%s", re, status)
		}
	}
	for _, what := range []string{"calls", "channels", "registrations"} {
		if got := api("show " + what + " count"); got != "\n0 total.\n" {
			t.Fatalf("show %s count: %q", what, got)
		}
	}
	if got := api("show channels as json"); got != `{"row_count":0}` {
		t.Fatalf("show channels as json: %q", got)
	}
	fmt.Fprintf(conn, "bgapi originate {originate_timeout=10,ignore_early_media=true,origination_caller_id_name=Lodestar_Live,"+
		"origination_caller_id_number=130,absolute_codec_string=PCMA,live_callback_token=abc123}sofia/internal/%s@%s:6060;fs_path=sip:192.0.2.3:6060 &lua(%s callback)\n\n",
		alicePhone, testDomain, script)
	if got := frame(); !strings.Contains(got, "+OK Job-UUID: ") {
		t.Fatalf("bgapi: %q", got)
	}
	var inv *sip.Message
	select {
	case inv = <-rang:
	case <-time.After(5 * time.Second):
		t.Fatal("the subscriber was not rung")
	}
	if from := inv.Get(sip.HdrFrom); !strings.Contains(from, "130@") || !strings.Contains(from, "Lodestar Live") {
		t.Fatalf("the call is from %q", from)
	}
	if got := strings.TrimSpace(waitFile(t, out)); got != "abc123 callback 1 mobile "+alicePhone {
		t.Fatalf("the script saw %q", got)
	}
	// A destination that is not a number, and something other than a script.
	fmt.Fprint(conn, "api originate sofia/gateway/carrier/abc &lua(x.lua)\n\n")
	if got := frame(); !strings.Contains(got, "api/response") {
		t.Fatalf("api: %q", got)
	}
	rest := make([]byte, 64)
	n, _ := rd.Read(rest)
	if !strings.HasPrefix(string(rest[:n]), "-ERR") {
		t.Fatalf("a bad originate was answered %q", rest[:n])
	}
}

// TestVoicemailText: a handset is told by text message that a voicemail
// was left for it (tas.voicemail.text), by the node's own SMS server.
func TestVoicemailText(t *testing.T) {
	a, newPhone := startSMS(t, func(cfg *config.Config) {
		cfg.Listeners = append(cfg.Listeners, config.Listener{Name: "t", Proto: "udp", Address: "127.0.0.1:27060"})
		cfg.TAS.Enabled = true
		cfg.TAS.Listeners = []string{"t"}
		cfg.TAS.Media = config.TASMedia{Address: "127.0.0.1", PortMin: 46000, PortMax: 46999, Codecs: []string{"PCMA"}}
		cfg.TAS.Defaults.NoReply = config.D(5 * time.Second)
		off := false
		cfg.TAS.BuiltinVoice = &off
		cfg.TAS.Numbers = []config.ServiceNumber{{Number: "121", App: "voicemail"}}
		cfg.TAS.Voicemail.Text = config.VoicemailText{Enabled: true, From: "121",
			Message: "Lodestar Voicemail: You have a new voicemail left at {time} by {caller}. Call {number} to listen."}
	})
	if a.T == nil {
		t.Fatal("the application server did not start")
	}
	alice, bob := newPhone("001010000000001", true, true), newPhone("001010000000002", true, true)
	aliceRTP := rtpSocket(t)
	alice.u.MediaPort, alice.u.MediaSDP = aliceRTP.LocalAddr().(*net.UDPAddr).Port, pcmaSDP
	bob.u.SetOnInvite(func(d *ua.Dialog, inv *sip.Message) (int, []byte) { return 0, nil }) // rings, never answers
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	dlg, res, err := alice.u.Call(ctx, "tel:+"+bobPhone)
	if err != nil {
		t.Fatalf("call: %v %+v", err, res)
	}
	tasMedia := sdpTarget(t, res.Body)
	time.Sleep(1600 * time.Millisecond)
	pcma, _ := codec.New(codec.Format{Name: "PCMA", ClockRate: 8000})
	sendCodecTone(t, aliceRTP, tasMedia, pcma, 8, 8000, 440, 75)
	// A caller who leaves a message and hangs up without sending DTMF
	// must still trigger the SMS notification.
	if bye, err := alice.u.Hangup(ctx, dlg); err != nil || bye.StatusCode != 200 {
		t.Fatalf("BYE after message: %v %+v", err, bye)
	}

	d, ud := deliverOf(t, bob.next("the text about the voicemail"))
	want := "Lodestar Voicemail: You have a new voicemail left at " + time.Now().Format("15:04") + " by +" + alicePhone + ". Call 121 to listen."
	if got := ud.Text; got != want && !strings.HasPrefix(got, "Lodestar Voicemail: You have a new voicemail left at ") {
		t.Fatalf("text %q, want %q", got, want)
	}
	if !strings.HasSuffix(ud.Text, " by +"+alicePhone+". Call 121 to listen.") || d.OA.Value != "121" {
		t.Fatalf("text %q from %+v", ud.Text, d.OA)
	}
}
