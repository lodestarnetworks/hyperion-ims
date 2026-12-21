package tas

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ukVoice(t *testing.T) *Voice {
	t.Helper()
	v := NewVoice(t.TempDir())
	v.SetBuiltin(true, "44", "0")
	return v
}

func wordsOf(v *Voice, text string) string {
	var out []string
	for _, tk := range v.words(text) {
		out = append(out, tk.word)
	}
	return strings.Join(out, " ")
}

func TestBuiltinWords(t *testing.T) {
	v := ukVoice(t)
	for in, want := range map[string]string{
		"today at 14:05":               "today at two oh five p m",
		"at 00:00":                     "at twelve a m",
		"at 12:30.":                    "at twelve thirty p m",
		"at 09:10":                     "at nine ten a m",
		"on 2 January at 07:00":        "on the second of january at seven a m",
		"on 23 March":                  "on the twenty third of march",
		"You have 3 new messages":      "you have three new messages",
		"and 40 seconds":               "and forty seconds",
		"Message 21,":                  "message twenty one",
		"call 150":                     "call one five zero",
		"to +447700900123.":            "to zero seven seven zero zero nine zero zero one two three",
		"from 4 4 7 7 0 0 9 0 0 1 2 3": "from zero seven seven zero zero nine zero zero one two three",
		"dial *#37#":                   "dial star hash three seven hash",
		"callers' numbers":             "callers numbers",
	} {
		if got := wordsOf(v, in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"447700900123":  "0 7 7 0 0, 9 0 0, 1 2 3",
		"+447700900123": "0 7 7 0 0, 9 0 0, 1 2 3",
		"441632960123":  "0 1 6 3 2, 9 6 0, 1 2 3",
		"442079460123":  "0 2 0 7 9, 4 6 0, 1 2 3",
		"12025550123":   "1 2 0 2 5, 5 5 0, 1 2 3",
		"150":           "1 5 0",
		"1571":          "1 5 7 1",
		"sip:alice@x":   "",
	} {
		if got := v.SpeakNumber(in); got != want {
			t.Errorf("SpeakNumber(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestVoicemailDepositGreeting(t *testing.T) {
	v := ukVoice(t)
	for reason, want := range map[string]string{
		"busy":          "is busy.",
		"no-answer":     "is not available.",
		"not-reachable": "is not available.",
		"unconditional": "is not available.",
	} {
		got := v.depositGreeting("447700900123", reason)
		if got != "The person you are calling, 0 7 7 0 0, 9 0 0, 1 2 3, "+want+" Please leave a message after the tone, then hang up." {
			t.Errorf("greeting for %s: %q", reason, got)
		}
	}
}

// TestBuiltinCoverage: everything the application server says, fixed or
// with numbers, times and dates in it, can be said by the built-in voice.
func TestBuiltinCoverage(t *testing.T) {
	v := ukVoice(t)
	now := time.Now()
	box := v.SpeakNumber("447700900123")
	sentences := []string{
		"The person you are calling, " + box + ", is not available. Please leave a message after the tone, then hang up.",
		"The person you are calling, " + box + ", is busy. Please leave a message after the tone, then hang up.",
		"The person you are calling is not available. Please leave a message after the tone, then hang up.",
		"Sorry, the number you have dialled has not been recognised.",
		"Please enter your PIN, then press hash.", "That PIN is not correct. Goodbye.",
		"You have " + Count(0, "new message") + ".", "You have " + Count(1, "new message") + " and " + Count(1, "saved message") + ".",
		"You have " + Count(14, "new message") + " and " + Count(37, "saved message") + ".",
		"Message 1, received " + spokenTime(now.Add(-time.Minute)) + ", from " + v.SpeakNumber("447700900101") + ".",
		"Message 2, received " + spokenTime(now.Add(-26*time.Hour)) + ", from a withheld number.",
		"Message 3, received " + spokenTime(now.Add(-4*24*time.Hour)) + ".",
		"Message 12, received " + spokenTime(now.Add(-40*24*time.Hour)) + ", from " + v.SpeakNumber("150") + ".",
		"To replay this message, press 1. To delete it, press 7. To save it, press 9. For the next message, press hash.",
		"Message deleted.", "Message saved.",
		"There are no more messages. To hear your messages again, press 1. To change your greeting, press 0. Otherwise, hang up.",
		"Goodbye.", "After the tone, say your greeting, then press hash.", "Nothing was recorded.", "Your greeting is:",
		"To keep it, press 1. To record it again, press 2. To use the standard greeting, press 3.",
		"Your greeting is saved.", "The standard greeting will be used.", "No message was recorded. Goodbye.",
		"Sorry, the message could not be saved. Goodbye.", "Your message has been saved. Goodbye.",
		"At the third stroke, the time will be 14:05 precisely.", "At the third stroke, the time will be 23:59 and 50 seconds.",
		"There is no record of your last caller.",
		"You were called " + spokenTime(now.Add(-2*time.Hour)) + ". The caller withheld their number.",
		"Telephone number " + v.SpeakNumber("442079460123") + " called " + spokenTime(now.Add(-26*time.Hour)) + ". To call this number, press 3.",
		"The call could not be connected.", "Echo test. Speak, and you will hear yourself.",
		"Key test. Press any key, and it will be read back.", Spell("7"), Spell("*"), Spell("#"),
		"This service is not available.", "Sorry, this service is not available. Goodbye.", "Faxes cannot be received at the moment.",
		"The number you called is busy. To be called back when it is free, press " + spokenKey("5") + ". Otherwise, please hang up.",
		"The number you called is not answering. To be called back after they next use their phone, press " + spokenKey("*") + ". Otherwise, please hang up.",
		"To be called back when this line is free, press 5 now. Otherwise, leave your message after the tone.",
		"This is your call back to " + speakTarget("tel:+447700900102") + ". Connecting you now.",
		"The line is busy again. You will be called back when it is free.",
		"You will be called back when the line is free. Goodbye.",
		"You will be called back after the person you called next uses their phone. Goodbye.",
		"You have one call back request, for 447700900102.", "You have 2 call back requests, for 447700900102, 447700900103.",
		"You already have as many call back requests as allowed. To cancel them, dial star hash three seven hash.",
		"Call forwarding when busy is on, to " + speakTarget("+447700900103") + ".", "Call forwarding always is off.",
		"Call forwarding when not answered is on, to voicemail.", "Call waiting is on.", "Showing callers' numbers is off.",
		"International calls outside the home country are now barred.", "Incoming calls are no longer barred.",
		"Your number is now withheld.", "This code is not recognised.", "The barring password is not correct.",
	}
	for _, s := range sentences {
		a, ok := v.speakBuiltin(s)
		if !ok {
			t.Errorf("the built-in voice cannot say %q (words: %q)", s, wordsOf(v, s))
			continue
		}
		if d := a.Duration(); d < 300*time.Millisecond || d > 25*time.Second {
			t.Errorf("%q takes %v", s, d)
		}
	}
	// The standard greeting, number and all, in a sensible time.
	if d := v.builtinDuration(sentences[0]); d < 7*time.Second || d > 16*time.Second {
		t.Fatalf("the greeting takes %v", d)
	}
	if _, ok := v.speakBuiltin("Welcome to the xyzzy hotline."); ok {
		t.Fatal("a sentence with unknown words must not be pieced together")
	}
}

func TestBuiltinFallback(t *testing.T) {
	v := ukVoice(t)
	a, err := v.Speak(context.Background(), "Your message has been saved. Goodbye.")
	if err != nil || a.Rate != voiceRate || a.Duration() < time.Second {
		t.Fatalf("built-in speech: %v %v", err, a.Duration())
	}
	if v.Kind() != "built-in" {
		t.Fatalf("kind %q", v.Kind())
	}
	v.SetBuiltin(false, "44", "0")
	if _, err := v.Speak(context.Background(), "Goodbye."); !errors.Is(err, ErrNoSpeech) {
		t.Fatalf("with the built-in voice off: %v", err)
	}
	if v.Kind() != "tones" {
		t.Fatalf("kind %q", v.Kind())
	}
}

// TestBuiltinSamples writes sample sentences as WAV files to
// $HYPERION_VOICE_SAMPLES, to listen to.
func TestBuiltinSamples(t *testing.T) {
	dir := os.Getenv("HYPERION_VOICE_SAMPLES")
	if dir == "" {
		t.Skip("set HYPERION_VOICE_SAMPLES to a directory")
	}
	v := ukVoice(t)
	for name, text := range map[string]string{
		"1-voicemail-greeting":    v.depositGreeting("447700900123", "no-answer"),
		"7-voicemail-busy":        v.depositGreeting("447700900123", "busy"),
		"8-number-not-recognised": "Sorry, the number you have dialled has not been recognised.",
		"2-mailbox":               "You have " + Count(2, "new message") + " and " + Count(1, "saved message") + ".",
		"3-message-header":        "Message 1, received " + spokenTime(time.Now().Add(-90*time.Minute)) + ", from " + v.SpeakNumber("441632960123") + ".",
		"4-menu":                  "To replay this message, press 1. To delete it, press 7. To save it, press 9. For the next message, press hash.",
		"5-speaking-clock":        "At the third stroke, the time will be 14:05 and 20 seconds.",
		"6-last-caller":           "Telephone number " + v.SpeakNumber("442079460123") + " called " + spokenTime(time.Now().Add(-26*time.Hour)) + ". To call this number, press 3.",
	} {
		a, ok := v.speakBuiltin(text)
		if !ok {
			t.Fatalf("%s: cannot say %q", name, text)
		}
		if err := a.SaveWAV(filepath.Join(dir, name+".wav")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBuiltinGreetingLength(t *testing.T) {
	v := ukVoice(t)
	box := v.SpeakNumber("447700900123")
	for _, s := range []string{box, "The person you are calling, " + box + ", is not available. Please leave a message after the tone, then hang up."} {
		t.Logf("%.2fs: %s", v.builtinDuration(s).Seconds(), s)
	}
}
