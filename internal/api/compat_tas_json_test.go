package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/core"
)

// compatTASConfig has a tas section of the shape a production node runs
// (Ut behind a local web server, voicemail with its text, USSD codes,
// service numbers of each kind, scripts with an event socket, speech and
// rating). Its codes, numbers, names, ports and paths are examples, not
// taken from any network's configuration.
const compatTASConfig = `ims:
  domain: ims.example.org
  mcc: "001"
  mnc: "01"
listeners:
  - { name: scscf, proto: udp, address: "192.0.2.10:6060" }
  - { name: tas, proto: udp, address: "192.0.2.10:7060" }
scscf:
  enabled: true
  listeners: [scscf]
tas:
  ut:
    listen: "127.0.0.1:18081"
    naf_host: "xcap.ims.mnc001.mcc001.pub.3gppnetwork.org"
    bsf_host: "bsf.mnc001.mcc001.pub.3gppnetwork.org"
  enabled: true
  listeners: [tas]
  name: "sip:192.0.2.10:7060"
  attach: all
  media: { address: "192.0.2.10", port_min: 46000, port_max: 46999 }
  voicemail:
    enabled: true
    mwi: true
    max_message: 2m
    max_messages: 50
    text: { enabled: true, from: "9001", message: "A new message came in at {time}." }
  defaults: { call_waiting: true, voicemail: true, no_reply: 25s }
  ussd:
    - { code: "*901#", name: "Code one", app: subscriber-menu }
    - { code: "*902#", name: "Code two", app: my-number }
    - { code: "*903#", name: "Code three", app: voicemail-status }
    - { code: "*901*2#", name: "Code four", app: call-settings }
  numbers:
    - { number: "9001", name: Service one, app: voicemail }
    - { number: "re:^mailbox-[0-9]+$", name: Service two, app: voicemail }
    - { number: "9003", name: Service three, app: last-caller }
    - number: "re:^[*#]?9004$"
      name: Service four
      app: script
      command: [/usr/bin/sudo, -n, -u, scripts, /usr/local/bin/hyperion-ims, lua, /srv/scripts/four.lua, start]
      vars: &vars
        network_addr: "192.0.2.10"
        sip_network_port: "{kind:mobile=5160,voice=5260}"
        sip_h_X-Example-User: "{caller}"
    - number: "9005"
      from: "^447700900[0-9]{3}$"
      name: Service five
      app: script
      command: [/srv/scripts/five]
      vars: { sip_h_X-Example-Balance: "{caller}" }
    - { number: "re:^(91[0-9][0-9])$", name: Service six, app: script, command: [/srv/scripts/six, "{1}"] }
    - { number: "re:^[*#]9200$", name: Service seven, app: announcement, tone: "tone_stream://%(500,500,440)" }
    - { number: "re:^#93([4-6][0-9][0-9])$", name: Service eight, app: reject, code: "$1" }
    - number: "441632960001"
      incoming: true
      name: Service nine
      app: script
      command: [/srv/scripts/nine]
      vars: { destination_number: "incoming-441632960001" }
  scripts:
    radio:
      - https://radio.example.org/one.mp3
    sounds: /srv/sounds
    streams:
      hold: /srv/music/hold
    allow:
      - /srv/sounds
      - /srv/music
    map:
      /home/scripts/sounds: /srv/sounds
    event_socket:
      listen: "127.0.0.1:18082"
      password_file: /etc/example/esl-password
      command: [/srv/scripts/run, lua]
      vars: *vars
      caller_id: "9300"
      caller_name: Example service
  clir_prefix: "#31#"
  clip_prefix: "*31#"
  tts:
    url: "http://127.0.0.1:18083/speak"
    method: POST
    body: '{"input": {text}, "speaker": {voice}}'
    voice: example
    timeout: 6s
  rating:
    command: [/srv/scripts/rate]
    for: flagged
    prompts_dir: /srv/prompts
`

// compatPublicMainTAS is the tas object public main (6789bef) shows in GET
// /api/v1/config for compatTASConfig: for each object in it, by its path,
// its keys. Nothing was added since but the settings the review rounds
// brought, and those are left out while they are not set.
var compatPublicMainTAS = map[string]string{
	"": "aliases aoc attach builtin_voice call_completion clip_prefix clir_prefix cnam conference_factory conference_max " +
		"defaults diameter diversion_header enabled fax legacy_sources listeners max_diversions mcid_code media name " +
		"notify_forwarding numbers prompts_dir rating ringback scripts scscf sh tones transfer tts ussd ut voicemail " +
		"webhook_timeout",
	"aoc":                       "currency interval rates",
	"call_completion":           "busy_duration digit enabled max_per_callee max_per_caller no_reply_duration offer recall_timeout voicemail",
	"cnam":                      "names timeout url",
	"defaults":                  "call_waiting no_reply voicemail",
	"diameter":                  "origin_host origin_realm",
	"fax":                       "detect ecm email enabled header ident retention_days retries retry_delay t38",
	"fax.email":                 "from password password_file smtp username",
	"media":                     "address advertise codecs port_max port_min",
	"numbers[0]":                "app name number",
	"numbers[1]":                "app name number",
	"numbers[2]":                "app name number",
	"numbers[3]":                "app command name number vars",
	"numbers[3].vars":           "network_addr sip_h_X-Example-User sip_network_port",
	"numbers[4]":                "app command from name number vars",
	"numbers[4].vars":           "sip_h_X-Example-Balance",
	"numbers[5]":                "app command name number",
	"numbers[6]":                "app name number tone",
	"numbers[7]":                "app code name number",
	"numbers[8]":                "app command incoming name number vars",
	"numbers[8].vars":           "destination_number",
	"rating":                    "command completion_workers durable_completion for max_authorizing max_outstanding prompts_dir",
	"ringback":                  "enabled for tone",
	"scripts":                   "allow event_socket grace map max_call radio sounds streams",
	"scripts.event_socket":      "caller_id caller_name command listen password_file vars",
	"scripts.event_socket.vars": "network_addr sip_h_X-Example-User sip_network_port",
	"scripts.map":               "/home/scripts/sounds",
	"scripts.streams":           "hold",
	"sh":                        "enabled hss_host hss_realm store_services",
	"tts":                       "body command method timeout url voice",
	"ussd[0]":                   "app code name",
	"ussd[1]":                   "app code name",
	"ussd[2]":                   "app code name",
	"ussd[3]":                   "app code name",
	"ut":                        "bsf_host key_lifetime listen naf_host",
	"voicemail":                 "enabled max_message max_messages mwi retention_days text",
	"voicemail.text":            "enabled from message",
}

// compatObjectKeys records, for every object in v, its keys (sorted, joined
// by spaces) under its path: "" for v itself, "a.b" for a member, "a[0]"
// for an element.
func compatObjectKeys(v any, path string, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		keys := slices.Sorted(maps.Keys(x))
		out[path] = strings.Join(keys, " ")
		for _, k := range keys {
			p := k
			if path != "" {
				p = path + "." + k
			}
			compatObjectKeys(x[k], p, out)
		}
	case []any:
		for i, e := range x {
			compatObjectKeys(e, fmt.Sprintf("%s[%d]", path, i), out)
		}
	}
}

// compatShownTAS loads a configuration file's text as a node does and
// returns the tas object GET /api/v1/config shows for it.
func compatShownTAS(t *testing.T, text string) map[string]any {
	t.Helper()
	c, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the example configuration does not validate: %v", err)
	}
	s := &Server{App: &app.App{Env: core.NewEnv(c, slog.New(slog.DiscardHandler), nil, nil, nil)}}
	rec := httptest.NewRecorder()
	s.getConfig(rec, httptest.NewRequest("GET", "/api/v1/config", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /api/v1/config: %d %s", rec.Code, rec.Body)
	}
	var shown map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &shown); err != nil {
		t.Fatal(err)
	}
	tas, ok := shown["tas"].(map[string]any)
	if !ok {
		t.Fatalf("no tas object in %s", rec.Body)
	}
	return tas
}

// TestCompatTASObjectAsBefore (R11-COMPAT-TAS-JSON): the release tool
// hashes the tas object of GET /api/v1/config under the running build and
// again under the new one, and restores the running build when the two
// differ. For a configuration that sets none of the settings added since
// public main, the object has exactly the keys public main shows: before
// the fix, tas.media gained "nat_latch": false. A setting that is set is
// shown.
func TestCompatTASObjectAsBefore(t *testing.T) {
	got := map[string]string{}
	compatObjectKeys(compatShownTAS(t, compatTASConfig), "", got)
	for _, path := range slices.Sorted(maps.Keys(compatPublicMainTAS)) {
		if got[path] != compatPublicMainTAS[path] {
			t.Errorf("tas %q has keys %q, public main %q", path, got[path], compatPublicMainTAS[path])
		}
	}
	for _, path := range slices.Sorted(maps.Keys(got)) {
		if _, ok := compatPublicMainTAS[path]; !ok {
			t.Errorf("tas %q (keys %q) is not in what public main shows", path, got[path])
		}
	}

	latched := strings.Replace(compatTASConfig, `port_max: 46999 }`, `port_max: 46999, nat_latch: true }`, 1)
	if latched == compatTASConfig {
		t.Fatal("the test did not set nat_latch")
	}
	media, _ := compatShownTAS(t, latched)["media"].(map[string]any)
	if media["nat_latch"] != true {
		t.Errorf("tas.media with nat_latch set: %v", media)
	}
}
