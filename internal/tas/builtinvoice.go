package tas

import (
	"bufio"
	"bytes"
	"embed"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// The built-in voice: recordings of everything the application server
// says (voicemail, the speaking clock, last caller, call completion,
// feature codes), whole sentences where they never change, and words and
// phrases where they do, so that sentences with numbers, times and dates
// are put together from them. It speaks when no recorded prompt and no
// speech synthesiser is configured, so voicemail works the moment the
// server is installed. Each clip uses 16-bit PCM at 16 kHz, with
// 20 ms of air before the speech and up to 60 ms after it.
//
//go:embed voice/en-GB
var voiceFS embed.FS

type builtinVoice struct {
	once     sync.Once
	clips    map[string]mrf.Audio
	maxWords int
}

var builtin builtinVoice

const voiceRate = 16000

func (b *builtinVoice) load() {
	b.once.Do(func() {
		b.clips = map[string]mrf.Audio{}
		list, err := voiceFS.ReadFile("voice/en-GB/phrases.tsv")
		if err != nil {
			return
		}
		sc := bufio.NewScanner(bytes.NewReader(list))
		for sc.Scan() {
			line := sc.Text()
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			cols := strings.Split(line, "\t") // file, words, text[, speed]
			if len(cols) < 3 {
				continue
			}
			raw, err := voiceFS.ReadFile("voice/en-GB/" + cols[0])
			if err != nil {
				continue
			}
			a, err := mrf.ReadWAV(bytes.NewReader(raw))
			if err != nil || a.Rate != voiceRate {
				continue
			}
			b.clips[cols[1]] = a
			b.maxWords = max(b.maxWords, len(strings.Fields(cols[1])))
		}
	})
}

// runWords are the words of phone numbers and codes: said one after the
// other with nothing added between them, as people read digits out. Each
// has a second recording, its in-run form ("~seven").
var runWords = map[string]bool{"zero": true, "one": true, "two": true, "three": true, "four": true, "five": true, "six": true,
	"seven": true, "eight": true, "nine": true, "oh": true, "star": true, "hash": true}

// spokenToken is a word to say and the pause that follows it: 0 none,
// 1 a comma's, 2 a sentence's.
type spokenToken struct {
	word  string
	pause int
}

var (
	units = []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
		"thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"}
	tens     = []string{"", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"}
	ordinals = []string{"", "first", "second", "third", "fourth", "fifth", "sixth", "seventh", "eighth", "ninth", "tenth", "eleventh",
		"twelfth", "thirteenth", "fourteenth", "fifteenth", "sixteenth", "seventeenth", "eighteenth", "nineteenth", "twentieth"}
	monthNames = "january|february|march|april|may|june|july|august|september|october|november|december"

	clockRe   = regexp.MustCompile(`\b([01]?\d|2[0-3]):([0-5]\d)\b`)
	dateRe    = regexp.MustCompile(`(?i)\b([1-9]|[12]\d|3[01]) (` + monthNames + `)\b`)
	spelledRe = regexp.MustCompile(`\+?\b\d(?:,? \d){6,}\b`)
	codeRe    = regexp.MustCompile(`[*#][0-9*#]*[0-9][0-9*#]*`)
	longRe    = regexp.MustCompile(`\+?\b\d{7,}\b`)
	numberRe  = regexp.MustCompile(`\d+`)
)

// cardinal is 0-99 in words, larger numbers digit by digit.
func cardinal(n string) string {
	v, err := strconv.Atoi(n)
	switch {
	case err != nil || len(n) > 2 && n[0] == '0' || v > 99:
		return digitWords(n)
	case v < 20:
		return units[v]
	case v%10 == 0:
		return tens[v/10]
	}
	return tens[v/10] + " " + units[v%10]
}

func digitWords(n string) string {
	var w []string
	for _, c := range n {
		if c >= '0' && c <= '9' {
			w = append(w, units[c-'0'])
		}
	}
	return strings.Join(w, " ")
}

func ordinal(d int) string {
	switch {
	case d <= 20:
		return ordinals[d]
	case d == 30:
		return "thirtieth"
	}
	return tens[d/10] + " " + ordinals[d%10]
}

// clockWords says a 24-hour time the British way, on a 12-hour clock:
// 14:05 is "two oh five p m", 09:30 "nine thirty a m", 12:00 "twelve p m".
func clockWords(h, m int) string {
	ampm := "a m"
	if h >= 12 {
		ampm = "p m"
	}
	h12 := h % 12
	if h12 == 0 {
		h12 = 12
	}
	s := cardinal(strconv.Itoa(h12))
	switch {
	case m == 0:
	case m < 10:
		s += " oh " + units[m]
	default:
		s += " " + cardinal(strconv.Itoa(m))
	}
	return s + " " + ampm
}

// groupDigits writes a phone number in groups, as people read them out:
// 11 digits 5-3-3 (07700 900 123), 10 digits 4-3-3, others in threes.
func groupDigits(d string) string {
	var sizes []int
	switch len(d) {
	case 11:
		sizes = []int{5, 3, 3}
	case 10:
		sizes = []int{4, 3, 3}
	default:
		for n := len(d); n > 0; {
			switch {
			case n == 4:
				sizes, n = append(sizes, 4), 0
			case n <= 3:
				sizes, n = append(sizes, n), 0
			default:
				sizes, n = append(sizes, 3), n-3
			}
		}
	}
	var parts []string
	for _, s := range sizes {
		parts = append(parts, digitWords(d[:s]))
		d = d[s:]
	}
	return strings.Join(parts, ", ")
}

// national writes an international number in national form (44 7700…
// becomes 07700… for country code 44 and national prefix 0).
func (v *Voice) national(d string) string {
	v.mu.Lock()
	cc, np := v.cc, v.np
	v.mu.Unlock()
	if cc != "" && np != "" && strings.HasPrefix(d, cc) && len(d) >= len(cc)+7 {
		return np + d[len(cc):]
	}
	return d
}

// words turns text into the built-in voice's words: times, dates and
// numbers into words (phone numbers digit by digit, in national form and
// groups), punctuation into pauses.
func (v *Voice) words(text string) []spokenToken {
	text = clockRe.ReplaceAllStringFunc(text, func(s string) string {
		m := clockRe.FindStringSubmatch(s)
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		return clockWords(h, mi)
	})
	text = dateRe.ReplaceAllStringFunc(text, func(s string) string {
		m := dateRe.FindStringSubmatch(s)
		d, _ := strconv.Atoi(m[1])
		return "the " + ordinal(d) + " of " + strings.ToLower(m[2])
	})
	phone := func(s string) string {
		var d strings.Builder
		for _, c := range s {
			if c >= '0' && c <= '9' {
				d.WriteRune(c)
			}
		}
		return groupDigits(v.national(d.String()))
	}
	// Service codes (*#37#) character by character.
	text = codeRe.ReplaceAllStringFunc(text, func(s string) string {
		var w []string
		for _, c := range s {
			switch c {
			case '*':
				w = append(w, "star")
			case '#':
				w = append(w, "hash")
			default:
				w = append(w, units[c-'0'])
			}
		}
		return " " + strings.Join(w, " ") + " "
	})
	text = spelledRe.ReplaceAllStringFunc(text, phone)
	text = longRe.ReplaceAllStringFunc(text, phone)
	text = numberRe.ReplaceAllStringFunc(text, cardinal)
	text = strings.NewReplacer("'", "", "’", "", "*", " star ", "#", " hash ").Replace(strings.ToLower(text))
	var out []spokenToken
	var w strings.Builder
	flush := func() {
		if w.Len() > 0 {
			out = append(out, spokenToken{word: w.String()})
			w.Reset()
		}
	}
	pause := func(p int) {
		flush()
		if len(out) > 0 && out[len(out)-1].pause < p {
			out[len(out)-1].pause = p
		}
	}
	for _, c := range text {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			w.WriteRune(c)
		case c == ',' || c == ';':
			pause(1)
		case c == '.' || c == '!' || c == '?' || c == ':':
			pause(2)
		default:
			flush()
		}
	}
	flush()
	return out
}

// speakBuiltin says text with the built-in voice, if every word of it is
// covered: the fewest recordings that cover it, joined with pauses where
// the punctuation is (the pauses inside a recording are its own).
func (v *Voice) speakBuiltin(text string) (mrf.Audio, bool) {
	builtin.load()
	toks := v.words(text)
	n := len(toks)
	if n == 0 || len(builtin.clips) == 0 {
		return mrf.Audio{}, false
	}
	const inf = 1 << 30
	best := make([]int, n+1)
	next := make([]int, n+1)
	for i := n - 1; i >= 0; i-- {
		best[i] = inf
		var key strings.Builder
		for l := 1; l <= builtin.maxWords && i+l <= n; l++ {
			if l > 1 {
				key.WriteByte(' ')
			}
			key.WriteString(toks[i+l-1].word)
			if _, ok := builtin.clips[key.String()]; ok && best[i+l] < inf && best[i+l]+1 <= best[i] {
				best[i], next[i] = best[i+l]+1, i+l
			}
		}
	}
	if best[0] >= inf {
		return mrf.Audio{}, false
	}
	// What is added between two recordings, on top of the air each
	// carries: a comma's or a sentence's pause, a breath between phrases,
	// nothing inside a run of digits.
	gap := func(p int, run bool) int {
		switch {
		case p == 1:
			return voiceRate * 200 / 1000
		case p == 2:
			return voiceRate * 400 / 1000
		case run:
			return 0
		}
		return voiceRate * 30 / 1000
	}
	var pcm []int16
	for i := 0; i < n; i = next[i] {
		var key []string
		for _, t := range toks[i:next[i]] {
			key = append(key, t.word)
		}
		clip := builtin.clips[strings.Join(key, " ")]
		// Inside a run of digits, every one but the last of its group is
		// said the way digits are in the middle of a run: shorter, level.
		run := next[i]-i == 1 && next[i] < n && toks[i].pause == 0 && runWords[toks[i].word] && runWords[toks[next[i]].word]
		if run {
			if in, ok := builtin.clips["~"+toks[i].word]; ok {
				clip = in
			}
		}
		pcm = append(pcm, clip.PCM...)
		if next[i] < n {
			pcm = append(pcm, make([]int16, gap(toks[next[i]-1].pause, run))...)
		}
	}
	return mrf.Audio{Rate: voiceRate, PCM: pcm}, true
}

// builtinDuration is how long text takes in the built-in voice (0 if it
// cannot say it), for tests and the console.
func (v *Voice) builtinDuration(text string) time.Duration {
	a, ok := v.speakBuiltin(text)
	if !ok {
		return 0
	}
	return a.Duration()
}

// SpeakNumber writes a number for speech: in national form, grouped, digit
// by digit ("0 7 7 0 0, 9 0 0, 1 2 3"); "" for anything but a number.
func (v *Voice) SpeakNumber(number string) string {
	var d strings.Builder
	for _, c := range number {
		switch {
		case c >= '0' && c <= '9':
			d.WriteRune(c)
		case !strings.ContainsRune("+ -()", c):
			return ""
		}
	}
	if d.Len() == 0 {
		return ""
	}
	n := d.String()
	if strings.HasPrefix(strings.TrimSpace(number), "+") || len(n) >= 7 {
		n = v.national(n)
	}
	var groups []string
	for _, g := range strings.Split(groupDigits(n), ", ") {
		var ds []string
		for _, w := range strings.Fields(g) {
			for i, u := range units[:10] {
				if u == w {
					ds = append(ds, strconv.Itoa(i))
				}
			}
		}
		groups = append(groups, strings.Join(ds, " "))
	}
	return strings.Join(groups, ", ")
}
