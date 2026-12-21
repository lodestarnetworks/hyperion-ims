package pg

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseDSN(t *testing.T) {
	c, err := ParseDSN("postgres://hyperion@db.example:6432/scscf?sslmode=verify-full&sslrootcert=/etc/ca.pem&connect_timeout=3")
	if err != nil || c.Host != "db.example" || c.Port != 6432 || c.User != "hyperion" || c.Database != "scscf" ||
		c.SSLMode != "verify-full" || c.RootCert != "/etc/ca.pem" || c.Timeout != 3*time.Second {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = ParseDSN("host=/var/run/postgresql dbname=scscf user=kamailio sslmode=disable")
	if err != nil || c.Host != "/var/run/postgresql" || c.Port != 5432 || c.Database != "scscf" || c.User != "kamailio" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []string{"host=x", "postgres://u@h/db?sslmode=maybe", "user=u port=99999", "user=u nonsense"} {
		if _, err := ParseDSN(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// Live tests run against a PostgreSQL server prepared by the test script
// (HYPERION_PG_TEST_DIR: its socket directory, CA and passwords).
func live(t *testing.T) (dir string, secret func(string) string) {
	dir = os.Getenv("HYPERION_PG_TEST_DIR")
	if dir == "" {
		t.Skip("no test PostgreSQL (HYPERION_PG_TEST_DIR)")
	}
	return dir, func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
}

func TestLiveAuthAndQueries(t *testing.T) {
	dir, secret := live(t)
	ctx := context.Background()
	for _, c := range []struct {
		name string
		cfg  Config
	}{
		{"trust over the Unix socket", Config{Host: dir, Port: 31432, User: "hims_local", Database: "scscf"}},
		{"SCRAM-SHA-256 over TLS (require)", Config{Host: "127.0.0.1", Port: 31432, User: "hims_scram", Password: secret("scram.pw"), Database: "scscf", SSLMode: "require"}},
		{"SCRAM-SHA-256 over TLS (verify-full)", Config{Host: "localhost", Port: 31432, User: "hims_scram", Password: secret("scram.pw"), Database: "scscf",
			SSLMode: "verify-full", RootCert: filepath.Join(dir, "ca.crt")}},
		{"MD5 without TLS", Config{Host: "127.0.0.1", Port: 31432, User: "hims_md5", Password: secret("md5.pw"), Database: "scscf", SSLMode: "disable"}},
		{"cleartext password", Config{Host: "127.0.0.1", Port: 31432, User: "hims_plain", Password: secret("plain.pw"), Database: "scscf", SSLMode: "disable"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := Connect(ctx, c.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			res, err := conn.Query(ctx, "SELECT username, ha1, enabled, pstn, display_name FROM voice_subscriber ORDER BY id")
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Columns) != 5 || res.Columns[2] != "enabled" || len(res.Rows) != 3 {
				t.Fatalf("%+v", res)
			}
			r := res.Rows[0]
			if *r[0] != "441632960747" || *r[2] != "1" || *r[3] != "t" || r[4] == nil {
				t.Fatalf("row %v", r)
			}
			if res.Rows[2][4] != nil {
				t.Fatal("NULL read as a value")
			}
		})
	}
	// Wrong password, a bad query, a read-only session.
	if _, err := Connect(ctx, Config{Host: "127.0.0.1", Port: 31432, User: "hims_scram", Password: "wrong", Database: "scscf", SSLMode: "require"}); err == nil {
		t.Fatal("a wrong password logged in")
	} else if e := new(Error); !errors.As(err, &e) || e.Code != "28P01" {
		t.Fatalf("wrong password: %v", err)
	}
	conn, err := Connect(ctx, Config{Host: dir, Port: 31432, User: "hims_local", Database: "scscf"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Query(ctx, "SELEC nonsense"); err == nil {
		t.Fatal("a syntax error passed")
	}
	if res, err := conn.Query(ctx, "SELECT 1 AS one"); err != nil || *res.Rows[0][0] != "1" {
		t.Fatalf("the connection is not usable after an error: %v", err)
	}
	if _, err := conn.Query(ctx, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Query(ctx, "DELETE FROM voice_subscriber"); err == nil {
		t.Fatal("a read-only session deleted rows")
	}
}
