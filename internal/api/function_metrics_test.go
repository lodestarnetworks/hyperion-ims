package api

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestFunctionMetricsPage: the metrics page says, for each function
// configured on the node and only those, that it is up and how busy it
// is, and gives the registrar's and the start time's figures.
func TestFunctionMetricsPage(t *testing.T) {
	_, ts, _ := testServer(t)
	res, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	text := string(raw)
	for _, want := range []string{
		`ims_function_up{function="scscf"} 1`,
		`ims_function_up{function="accounts"} 1`,
		`ims_function_requests_active{function="scscf"} 0`,
		`ims_function_requests_active{function="accounts"} 0`,
		"ims_accounts_registered 0",
		"ims_accounts_contacts 0",
		"# TYPE ims_call_legs gauge",
		"# TYPE ims_start_time_seconds gauge",
	} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("the metrics page lacks %q", want)
		}
	}
	// The test node runs no P-CSCF, I-CSCF, application server or SMS
	// server: a function that is not configured has no line.
	for _, absent := range []string{`function="pcscf"`, `function="icscf"`, "ims_pcscf_identities", "ims_pcscf_rx_sessions", "ims_tas_sessions_total"} {
		for _, l := range strings.Split(text, "\n") {
			if strings.HasPrefix(l, "ims_function_") && strings.Contains(l, absent) || strings.HasPrefix(l, absent) {
				t.Errorf("a function this node does not run is on the page: %s", l)
			}
		}
	}
	if t.Failed() {
		for _, l := range strings.Split(text, "\n") {
			if strings.HasPrefix(l, "ims_function") || strings.HasPrefix(l, "ims_accounts") || strings.HasPrefix(l, "ims_start") {
				t.Log(l)
			}
		}
	}
}
