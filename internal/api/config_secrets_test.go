package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"lodestarnetworks.co.uk/hyperion-ims/internal/app"
	"lodestarnetworks.co.uk/hyperion-ims/internal/config"
)

// secretName says whether a configuration field holds a credential by its
// name. Paths to files that hold one are not credentials.
func secretName(name string) bool {
	name = strings.ToLower(name)
	if strings.HasSuffix(name, "_file") {
		return false
	}
	for _, w := range []string{"password", "secret", "token", "hash", "psk", "credential"} {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// fillSecrets puts a distinct value in every credential field of v, adding
// an element to each list of structures on the way, and returns the values.
func fillSecrets(v reflect.Value, path string, out map[string]string) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.Type().Elem().Kind() != reflect.Struct {
			return
		}
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		fillSecrets(v.Elem(), path, out)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
			if name == "" {
				name = strings.ToLower(f.Name)
			}
			p := path + "." + name
			if fv := v.Field(i); fv.Kind() == reflect.String && secretName(name) {
				val := fmt.Sprintf("Sentinel%dValue", len(out)+1)
				fv.SetString(val)
				out[val] = p
			} else {
				fillSecrets(fv, p, out)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() != reflect.Struct {
			return
		}
		if v.Len() == 0 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := 0; i < v.Len(); i++ {
			fillSecrets(v.Index(i), fmt.Sprintf("%s[%d]", path, i), out)
		}
	}
}

// TestConfigShowsNoCredential: whatever field holds a password, secret,
// token or hash, the configuration the API shows (JSON and YAML) has it
// masked or left out. A credential field added later without a mask fails
// here.
func TestConfigShowsNoCredential(t *testing.T) {
	c := config.Default()
	c.Security.AdminPassword = "x"
	secrets := map[string]string{}
	fillSecrets(reflect.ValueOf(c).Elem(), "", secrets)
	for _, want := range []string{".security.admin_password", ".security.admin_password_hash", ".security.api_keys[0].hash",
		".turn.secret", ".turn.users[0].password", ".routing.hook.secret", ".routing.trunks[0].password", ".accounts.sync.password",
		".tas.fax.email.password"} {
		found := false
		for _, p := range secrets {
			found = found || p == want
		}
		if !found {
			t.Fatalf("the test did not fill %s (filled: %v)", want, secrets)
		}
	}
	j, err := json.Marshal(app.RedactedVersion(c))
	if err != nil {
		t.Fatal(err)
	}
	y, err := configYAML(c)
	if err != nil {
		t.Fatal(err)
	}
	for val, p := range secrets {
		if strings.Contains(string(j), val) {
			t.Errorf("GET /api/v1/config shows %s", p)
		}
		if strings.Contains(string(y), val) {
			t.Errorf("GET /api/v1/config/yaml shows %s", p)
		}
	}
	for _, key := range []string{"admin_password", "api_keys"} {
		if strings.Contains(string(y), key+":") {
			t.Errorf("the YAML has %s", key)
		}
	}
	if !strings.Contains(string(y), "admin_user:") || !strings.Contains(string(y), app.SecretMask) {
		t.Errorf("the YAML lost the administrator's name or the masks:\n%s", y)
	}
}

func secretsConfig(c *config.Config) {
	c.TURN.Secret = "turn-shared-secret-xyz"
	c.TURN.Users = []config.TURNUser{{Username: "webrtc", Password: "turn-user-password-xyz"}}
	c.Routing.Hook.URL, c.Routing.Hook.Secret = "https://hook.example/route", "hook-hmac-secret-xyz"
	c.TAS.Fax.Email.SMTP, c.TAS.Fax.Email.Username, c.TAS.Fax.Email.Password = "smtp.example:587", "fax", "smtp-password-xyz"
	c.Routing.Trunks = []config.Trunk{{ID: "carrier", Name: "Carrier", Address: "198.51.100.7:5060", Transport: "udp", Listener: "s",
		Username: "acct", Password: "trunk-password-xyz"}}
}

func getText(t *testing.T, c *client, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", c.base+path, nil)
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func putText(t *testing.T, c *client, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("PUT", c.base+path, strings.NewReader(body))
	req.Header.Set("Cookie", c.cookie)
	req.Header.Set("X-Hyperion-CSRF", "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// TestConfigSecretsStayHidden: a read key cannot fetch the configuration;
// the administrator sees every credential masked, the console password
// nowhere, and gets the credentials kept when the masked configuration
// comes back, unless what a credential is for changed.
func TestConfigSecretsStayHidden(t *testing.T) {
	s, ts, _ := testServerWith(t, secretsConfig)
	if sec := s.App.Env.Cfg().Security; sec.AdminPassword != "" || !strings.HasPrefix(sec.PasswordHash, "pbkdf2-sha256$") {
		t.Fatal("the running configuration still holds the console password")
	}
	admin := &client{t: t, base: ts.URL}
	if code, _ := admin.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login: %d", code)
	}
	_, out := admin.do("POST", "/api/v1/apikeys", map[string]any{"name": "grafana", "scopes": []string{"read"}})
	key, _ := out["key"].(string)
	reader := &client{t: t, base: ts.URL, bearer: key}
	for _, p := range []string{"/api/v1/config", "/api/v1/config/yaml", "/api/v1/config/versions", "/api/v1/config/versions/1"} {
		if code, _ := getText(t, reader, p); code != 403 {
			t.Errorf("read key GET %s: %d", p, code)
		}
	}
	leaks := []string{adminPassword, "pbkdf2-sha256", hashKey(key), "xyz"}
	code, y := getText(t, admin, "/api/v1/config/yaml")
	if code != 200 {
		t.Fatalf("GET yaml: %d", code)
	}
	code, j := getText(t, admin, "/api/v1/config")
	if code != 200 {
		t.Fatalf("GET config: %d", code)
	}
	for _, l := range leaks {
		if strings.Contains(y, l) || strings.Contains(j, l) {
			t.Errorf("the configuration shows %q", l)
		}
	}
	// The masked YAML goes back as it is: nothing changes.
	if code, body := putText(t, admin, "/api/v1/config/yaml?comment=same", y); code != 200 {
		t.Fatalf("PUT yaml: %d %s", code, body)
	}
	check := func(when string) {
		t.Helper()
		c := s.App.Env.Cfg()
		if c.TURN.Secret != "turn-shared-secret-xyz" || c.TURN.Users[0].Password != "turn-user-password-xyz" ||
			c.Routing.Hook.Secret != "hook-hmac-secret-xyz" || c.TAS.Fax.Email.Password != "smtp-password-xyz" ||
			c.Routing.Trunks[0].Password != "trunk-password-xyz" {
			t.Fatalf("%s: credentials lost: %+v %+v %+v", when, c.TURN, c.Routing.Hook, c.Routing.Trunks)
		}
	}
	check("after the YAML")
	// So does the JSON the console edits.
	var cfgMap map[string]any
	if err := json.Unmarshal([]byte(j), &cfgMap); err != nil {
		t.Fatal(err)
	}
	if code, out := admin.do("PUT", "/api/v1/config", map[string]any{"config": cfgMap, "comment": "same"}); code != 200 {
		t.Fatalf("PUT config: %d %v", code, out)
	}
	check("after the JSON")
	// A trunk sent elsewhere does not take its password along.
	trunk := cfgMap["routing"].(map[string]any)["trunks"].([]any)[0].(map[string]any)
	trunk["address"] = "203.0.113.66:5060"
	code, out = admin.do("PUT", "/api/v1/config", map[string]any{"config": cfgMap, "comment": "moved"})
	if code != 422 || !strings.Contains(fmt.Sprint(out["problems"]), "routing.trunks[carrier].password") {
		t.Fatalf("moved trunk with a masked password: %d %v", code, out)
	}
	if c := s.App.Env.Cfg(); c.Routing.Trunks[0].Address != "198.51.100.7:5060" {
		t.Fatal("the refused change was applied")
	}
	// With the password typed again it goes through.
	trunk["password"] = "new-trunk-password"
	if code, out := admin.do("PUT", "/api/v1/config", map[string]any{"config": cfgMap, "comment": "moved"}); code != 200 {
		t.Fatalf("moved trunk with its password: %d %v", code, out)
	}
	if c := s.App.Env.Cfg(); c.Routing.Trunks[0].Address != "203.0.113.66:5060" || c.Routing.Trunks[0].Password != "new-trunk-password" {
		t.Fatalf("trunk: %+v", c.Routing.Trunks[0])
	}
	// The console password still signs in.
	again := &client{t: t, base: ts.URL}
	if code, _ := again.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": adminPassword}); code != 200 {
		t.Fatalf("login after the changes: %d", code)
	}
}
