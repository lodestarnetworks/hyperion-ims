package tas

import (
	"fmt"
	"strings"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// These services are read-only. Only the trusted served public number
// selects a mailbox. A menu reply never supplies a subscriber identity.
func (t *TAS) subscriberInfo(s served, app string) string {
	if !s.reg || !s.orig || !isDigits(s.key) || len(s.key) < 7 || len(s.key) > 15 || s.key[0] == '0' {
		return "Your number is unavailable. Please contact customer services."
	}
	switch app {
	case "my-number":
		return "Your number is +" + s.key + "."
	case "voicemail-status":
		if !config.On(t.Cfg().TAS.Voicemail.Enabled) || t.Boxes == nil {
			return "Voicemail is unavailable."
		}
		unread, heard := t.Boxes.Counts(s.key)
		return fmt.Sprintf("Voicemail\nNew messages: %d\nHeard messages: %d", unread, heard)
	case "call-settings":
		svc, _ := t.Services(s.key)
		shown := svc.OIR != "permanent" && svc.OIR != "temporary-restricted"
		return strings.Join([]string{onOff("Call waiting", svc.CallWaiting), onOff("Outgoing caller ID", shown), onOff("Forwarding all calls", svc.Forwarding.Unconditional != "")}, "\n")
	}
	return "This service is not available."
}

// subscriberMenu also serves handsets that can display a final result
// but didn't negotiate the INFO package for interactive input.
func (t *TAS) subscriberMenu(u *ussdSession, c config.USSDCode) {
	title := strings.TrimSpace(c.Name)
	if title == "" {
		title = "My services"
	}
	if !u.interactive {
		var lines []string
		for _, app := range []string{"my-number", "voicemail-status", "call-settings"} {
			for _, item := range t.Cfg().TAS.USSD {
				if item.App == app && !strings.HasPrefix(item.Code, "re:") {
					lines = append(lines, item.Code+" "+item.Name)
					break
				}
			}
		}
		if len(lines) == 0 {
			lines = []string{t.subscriberInfo(u.s, "my-number")}
		}
		u.reply(title+"\n"+strings.Join(lines, "\n"), true)
		return
	}
	menu := title + "\n1. My number\n2. Voicemail\n3. Call settings\n0. Exit"
	prompt := menu
	for attempt := 0; attempt < 3; attempt++ {
		choice, ok := u.reply(prompt, false)
		if !ok {
			return
		}
		switch choice {
		case "0":
			u.reply("Goodbye.", true)
			return
		case "1", "2", "3":
			app := []string{"my-number", "voicemail-status", "call-settings"}[choice[0]-'1']
			u.reply(t.subscriberInfo(u.s, app), true)
			return
		default:
			prompt = "Choose 1, 2, 3 or 0.\n" + menu
		}
	}
	u.reply("No option selected. Please try again.", true)
}
