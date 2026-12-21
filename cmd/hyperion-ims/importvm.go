package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
	"lodestarnetworks.co.uk/hyperion-ims/internal/tas"
)

// runImportVoicemail copies FreeSWITCH mod_voicemail mailboxes into this
// node's data directory, with the node stopped (while it runs, use the
// console's import, which goes through the running server).
func runImportVoicemail(args []string) {
	fs := flag.NewFlagSet("import-voicemail", flag.ExitOnError)
	cfgPath := fs.String("config", envOr("HIMS_CONFIG", "/etc/hyperion-ims/hyperion-ims.yaml"), "configuration file")
	db := fs.String("db", "/usr/local/freeswitch/db/voicemail_default.db", "FreeSWITCH's voicemail database (SQLite)")
	storage := fs.String("storage", "/usr/local/freeswitch/storage/voicemail", "FreeSWITCH's voicemail storage directory")
	directory := fs.String("directory", "/usr/local/freeswitch/etc/freeswitch/directory", "FreeSWITCH's directory XML, for vm-password (\"\" to skip)")
	domain := fs.String("domain", "", "import only this FreeSWITCH domain")
	mapping := fs.String("map", "", "rename users: 1000=442079460567,1001=...")
	dry := fs.Bool("dry-run", false, "report what would be imported without changing anything")
	_ = fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fail(err)
	}
	if running(cfg) {
		fail(fmt.Errorf("hyperion-ims is running (its console answers on %s): stop it first, or import from the console", cfg.HTTP.Listen))
	}
	o := tas.FSImport{DB: *db, Storage: *storage, Directory: *directory, Domain: *domain, DryRun: *dry, Map: map[string]string{}}
	for _, kv := range strings.Split(*mapping, ",") {
		if from, to, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			o.Map[from] = to
		}
	}
	dir := filepath.Join(cfg.Data.Dir, "tas")
	store, err := tas.OpenStore(filepath.Join(dir, "services.json"))
	if err != nil {
		fail(err)
	}
	boxes, err := tas.OpenMailboxes(filepath.Join(dir, "voicemail"))
	if err != nil {
		fail(err)
	}
	rep, err := tas.ImportFreeSWITCH(boxes, store, tas.Defaults(cfg), tas.NumberingOf(cfg).Key, o)
	if err != nil {
		fail(err)
	}
	b, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(b))
}

func running(cfg *config.Config) bool {
	addr := cfg.HTTP.Listen
	if addr == "" {
		return false
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
