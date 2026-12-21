package routing

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

func TestOwnedDirectoryClassification(t *testing.T) {
	queries := 0
	result := Unavailable
	e := Engine{reserved: regexp.MustCompile("^447700900[4-9][0-9]{2}$"), exempt: regexp.MustCompile("^(447700900[01][0-9]{2}|1800[12][0-9]+)$"), onNet: []string{"4477009007"}, directory: func(string) DestinationClass {
		queries++
		return result
	}}
	for _, n := range []string{"", "999", "112", "123", "447700900015", "447700900125", "1800112345678", "1800212345678", "1234567 OR 1=1"} {
		if c := e.Classify("INVITE", n); c != External || queries != 0 {
			t.Fatalf("service or nonnumeric input triggered lookup: %s %d %d", n, c, queries)
		}
	}
	for _, method := range []string{"BYE", "ACK", "OPTIONS", "UPDATE"} {
		if c := e.Classify(method, "441632960101"); c != External || queries != 0 {
			t.Fatalf("%s triggered directory lookup", method)
		}
	}
	for _, c := range []DestinationClass{Owned, Inactive, Unavailable, External} {
		result = c
		if got := e.Classify("INVITE", "441632960101"); got != c {
			t.Fatalf("got %d, want %d", got, c)
		}
		want := c
		if c == External {
			want = Owned
		}
		if got := e.Classify("MESSAGE", "447700900700"); got != want {
			t.Fatalf("reserved legacy range: got %d, want %d", got, want)
		}
	}
	if got := e.Classify("INVITE", "44770090070099"); got != External {
		t.Fatalf("invalid length for the old allocation classified local")
	}
	e.directory = nil
	if !e.Classify("INVITE", "447700900700").Local() || e.Classify("INVITE", "441632960101") != External {
		t.Fatal("site without exact directory lost static prefix routing")
	}
}

// HYPERION_DIRECTORY_POLICY_DSN is a disposable PostgreSQL fixture with
// synthetic numbers and a controlled heartbeat. The test only reads it.
func TestOwnedDirectoryPostgres(t *testing.T) {
	dsn := os.Getenv("HYPERION_DIRECTORY_POLICY_DSN")
	if dsn == "" {
		t.Skip("no temporary routing-directory PostgreSQL")
	}
	e := Engine{reserved: regexp.MustCompile("^447700900[4-9][0-9]{2}$"), directory: directoryLookup(config.AccountSync{DSN: dsn})}
	unhealthy := os.Getenv("HYPERION_DIRECTORY_POLICY_UNHEALTHY") != ""
	for n, want := range map[string]DestinationClass{
		"441632960101": Owned, "441632960103": Inactive, "441632960104": External,
		"441632960105": Unavailable, "441632960106": Unavailable,
		"447700900704": Owned, "447700900707": Inactive,
	} {
		if unhealthy {
			want = Unavailable
		}
		if got := e.Classify("INVITE", n); got != want {
			t.Errorf("%s: got %d, want %d", n, got, want)
		}
	}
}

func TestDirectoryHasNoImplicitAllocations(t *testing.T) {
	c := config.Default()
	c.Routing.IMSDirectory = true
	c.Accounts.Sync.DSN = "host=db.example"
	absent := func(string) DestinationClass { return External }
	e := New(c, nil)
	e.directory = absent
	if e.Classify("INVITE", "447700900701") != External {
		t.Fatal("implicit local allocation")
	}
	c.Routing.DirectoryReserved = "^4477009007[0-9]{2}$"
	c.Routing.DirectoryExempt = "^447700900702$"
	e = New(c, nil)
	e.directory = absent
	if e.Classify("INVITE", "447700900701") != Owned || e.Classify("INVITE", "447700900702") != External {
		t.Fatal("operator allocation policy was not applied")
	}
	e.directory = func(string) DestinationClass { return Inactive }
	if e.Classify("MESSAGE", "447700900701") != Inactive {
		t.Fatal("allocation overrode a disabled subscriber")
	}
	c.Routing.DirectoryReserved = "["
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "directory_reserved") {
		t.Fatal("expected pattern validation", err)
	}
}
