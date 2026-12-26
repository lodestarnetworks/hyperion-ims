package config

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// smsConfig is the default configuration with the SMS server on.
func smsConfig() *Config {
	c := Default()
	c.Listeners = append(c.Listeners, Listener{Name: "smsc", Proto: "udp", Address: "127.0.0.1:5070"})
	c.SMS.Enabled = true
	c.SMS.Listeners = []string{"smsc"}
	c.ApplyDefaults()
	return c
}

// TestSMSSettingsLeftOut: the SMS settings this version added are left out
// of a written file unless they were set, as other new settings are, so
// that the version before, which refuses keys it does not know, still
// loads a file saved from the console or the API (SMS-5). Their defaults
// apply where they are used; set ones are written and read back.
func TestSMSSettingsLeftOut(t *testing.T) {
	c := smsConfig()
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "sms") {
		t.Fatalf("the default SMS settings are refused: %v", err)
	}
	out, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		SMS struct {
			Keys  map[string]any `yaml:",inline"`
			Queue map[string]any `yaml:"queue"`
		} `yaml:"sms"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc.SMS.Keys["special_from"]; ok {
		t.Errorf("sms.special_from written out unset")
	}
	for _, k := range []string{"off_net", "max_sending", "max_validity", "max_messages", "max_per_sender", "max_per_destination", "sender_rate"} {
		if _, ok := doc.SMS.Queue[k]; ok {
			t.Errorf("sms.queue.%s written out unset", k)
		}
	}
	if _, ok := doc.SMS.Queue["validity"]; !ok {
		t.Fatalf("the queue settings were not read: %v", doc.SMS.Queue)
	}

	set, err := Parse([]byte("ims:\n  domain: ims.example\nsms:\n  special_from: \"^447700900002$\"\n  queue:\n    off_net: queue\n" +
		"    max_sending: -1\n    max_validity: 240h\n    max_messages: 10\n    max_per_sender: 2\n    max_per_destination: 3\n    sender_rate: 4\n"))
	if err != nil {
		t.Fatal(err)
	}
	out, err = set.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	q := back.SMS.Queue
	if back.SMS.SpecialFrom != "^447700900002$" || q.OffNet != "queue" || q.MaxSending != -1 || q.MaxValidity.Duration != 240*time.Hour ||
		q.MaxMessages != 10 || q.MaxPerSender != 2 || q.MaxPerDestination != 3 || q.SenderRate != 4 {
		t.Fatalf("set settings read back as %q %+v", back.SMS.SpecialFrom, q)
	}

	for _, bad := range []func(c *Config){
		func(c *Config) { c.SMS.Queue.OffNet = "deliver" },
		func(c *Config) { c.SMS.Queue.MaxValidity = D(time.Hour) },
	} {
		c := smsConfig()
		bad(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "sms.queue") {
			t.Errorf("%+v not refused: %v", c.SMS.Queue, err)
		}
	}
}

// TestSMSFieldToE164: a webhook can be sent the destination in its
// international form as well as the one the handset sent (SMS-4).
func TestSMSFieldToE164(t *testing.T) {
	c := smsConfig()
	c.SMS.Routes = []SMSRoute{{Name: "service", Action: "webhook", URL: "http://127.0.0.1:8080/mo", Fields: []string{"to", "number=to_e164"}}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil && strings.Contains(err.Error(), "sms") {
		t.Fatalf("refused: %v", err)
	}
}
