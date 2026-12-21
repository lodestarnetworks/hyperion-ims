package tas

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/mrf"
)

// TestImportFreeSWITCH builds a FreeSWITCH voicemail store (an SQLite
// index written by SQLite itself, WAV recordings, directory XML) and
// imports it.
func TestImportFreeSWITCH(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 (with sqlite3) writes the FreeSWITCH database")
	}
	dir := t.TempDir()
	storage := filepath.Join(dir, "storage", "voicemail")
	box := filepath.Join(storage, "default", "192.0.2.3", "441632960747")
	if err := os.MkdirAll(box, 0o755); err != nil {
		t.Fatal(err)
	}
	tone := func(f float64, secs float64) mrf.Audio {
		pcm := make([]int16, int(8000*secs))
		for i := range pcm {
			pcm[i] = int16(8000 * math.Sin(2*math.Pi*f*float64(i)/8000))
		}
		return mrf.Audio{Rate: 8000, PCM: pcm}
	}
	_ = tone(440, 2).SaveWAV(filepath.Join(box, "msg_aaaa-1111.wav"))
	_ = tone(660, 3).SaveWAV(filepath.Join(box, "msg_bbbb-2222.wav"))
	_ = tone(330, 1).SaveWAV(filepath.Join(box, "greeting_1.wav"))
	// The index points at the old storage path for one message (moved).
	db := filepath.Join(dir, "voicemail_default.db")
	script := `
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.executescript("""CREATE TABLE voicemail_msgs (created_epoch INTEGER, read_epoch INTEGER, username VARCHAR(255), domain VARCHAR(255),
 uuid VARCHAR(255), cid_name VARCHAR(255), cid_number VARCHAR(255), in_folder VARCHAR(255), file_path VARCHAR(255),
 message_len INTEGER, flags VARCHAR(255), read_flags VARCHAR(255), forwarded_by VARCHAR(255));
CREATE TABLE voicemail_prefs (username VARCHAR(255), domain VARCHAR(255), name_path VARCHAR(255), greeting_path VARCHAR(255), password VARCHAR(255));""")
box = sys.argv[2]
con.execute("INSERT INTO voicemail_msgs VALUES (1764000000,0,'441632960747','192.0.2.3','aaaa-1111','Ann','02079460001','inbox',?,2,'','B_NORMAL','')", (box + "/msg_aaaa-1111.wav",))
con.execute("INSERT INTO voicemail_msgs VALUES (1764000500,1764001000,'441632960747','192.0.2.3','bbbb-2222','','anonymous','inbox','/old/place/msg_bbbb-2222.wav',3,'','B_NORMAL','')")
con.execute("INSERT INTO voicemail_msgs VALUES (1764000900,0,'441632960747','192.0.2.3','cccc-3333','x','1','inbox','/nowhere/msg_cccc-3333.wav',3,'','B_NORMAL','')")
con.execute("INSERT INTO voicemail_msgs VALUES (1764000950,0,'441632960747','192.0.2.3','dddd-4444','x','1','inbox','/nowhere/x.wav',3,'delete','B_NORMAL','')")
con.execute("INSERT INTO voicemail_msgs VALUES (1764000990,0,'1000','other.domain','eeee-5555','x','1','inbox','/nowhere/y.wav',3,'','B_NORMAL','')")
con.execute("INSERT INTO voicemail_prefs VALUES ('441632960747','192.0.2.3','',?,'9999')", (box + "/greeting_1.wav",))
con.commit()
`
	if out, err := exec.Command(py, "-I", "-c", script, db, box).CombinedOutput(); err != nil {
		t.Skipf("python3 sqlite3: %v %s", err, out)
	}
	xmlDir := filepath.Join(dir, "directory", "default")
	_ = os.MkdirAll(xmlDir, 0o755)
	_ = os.WriteFile(filepath.Join(xmlDir, "441632960747.xml"), []byte(`<include><user id="441632960747"><params>
  <param name="password" value="sip-secret"/><param name="vm-password" value="2468"/></params></user></include>`), 0o644)

	boxes, _ := OpenMailboxes(filepath.Join(dir, "hyperion", "voicemail"))
	store, _ := OpenStore(filepath.Join(dir, "hyperion", "services.json"))
	key := func(u string) string { return u }
	o := FSImport{DB: db, Storage: storage, Directory: filepath.Join(dir, "directory"), Domain: "192.0.2.3"}

	dry := o
	dry.DryRun = true
	rep, err := ImportFreeSWITCH(boxes, store, Services{}, key, dry)
	if err != nil || rep.Messages != 2 || len(boxes.List("441632960747")) != 0 {
		t.Fatalf("dry run: %+v %v", rep, err)
	}
	rep, err = ImportFreeSWITCH(boxes, store, Services{}, key, o)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Mailboxes != 1 || rep.Messages != 2 || rep.Greetings != 1 || rep.PINs != 1 || rep.Skipped != 1 {
		t.Fatalf("%+v", rep)
	}
	msgs := boxes.List("441632960747")
	if len(msgs) != 2 {
		t.Fatalf("%+v", msgs)
	}
	a, b := msgs[0], msgs[1]
	if a.ID != "fs-aaaa-1111" || a.From != "02079460001" || !a.New || !a.Received.Equal(time.Unix(1764000000, 0)) || math.Abs(a.Seconds-2) > 0.01 {
		t.Fatalf("first message %+v", a)
	}
	if !b.Withheld || b.From != "" || b.New || math.Abs(b.Seconds-3) > 0.01 {
		t.Fatalf("second message (moved, heard, withheld) %+v", b)
	}
	if audio, err := boxes.Audio("441632960747", a.ID); err != nil || len(audio.PCM) != 16000 {
		t.Fatalf("recording: %d samples, %v", len(audio.PCM), err)
	}
	if g, ok := boxes.Greeting("441632960747"); !ok || len(g.PCM) != 8000 {
		t.Fatal("greeting not imported")
	}
	if s, _ := store.Get("441632960747", Services{}); s.Voicemail.PIN != "2468" {
		t.Fatalf("PIN %q (the directory's vm-password wins)", s.Voicemail.PIN)
	}
	// Again: nothing new.
	rep, err = ImportFreeSWITCH(boxes, store, Services{}, key, o)
	if err != nil || rep.Messages != 0 || rep.Existing != 2 || len(boxes.List("441632960747")) != 2 {
		t.Fatalf("second run: %+v %v", rep, err)
	}
}
