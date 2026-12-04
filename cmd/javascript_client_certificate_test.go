package cmd

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	enumerate "github.com/Method-Security/webscan/generated/go/enumerate"
)

func executeJavascript(t *testing.T, args ...string) (*WebScan, error) {
	t.Helper()
	app := NewWebScan("test")
	app.InitRootCommand()
	app.InitEnumerateCommand()
	app.RootCmd.PersistentPostRunE = nil
	var output bytes.Buffer
	app.RootCmd.SetOut(&output)
	app.RootCmd.SetErr(&output)
	app.RootCmd.SetArgs(append([]string{"enumerate", "javascript"}, args...))
	return app, app.RootCmd.Execute()
}

func TestJavascriptClientCertificateArtifacts(t *testing.T) {
	password := "javascript-test-password"
	encoded := clientBundle(t, password)
	t.Setenv("TEST_JS_P12", encoded)
	t.Setenv("TEST_JS_PASSWORD", password)
	var mu sync.Mutex
	seen := map[string]bool{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 {
			t.Error("missing client identity")
		}
		mu.Lock()
		seen[r.URL.Path] = true
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<script src="/main.js"></script>`)
		case "/main.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `import("./assets/chunk-abc.js");`)
		case "/assets/chunk-abc.js":
			_, _ = io.WriteString(w, `fetch("/api/orders");`)
		case "/main.js.map", "/assets/chunk-abc.js.map":
			_, _ = io.WriteString(w, `{"version":3,"sources":[],"mappings":""}`)
		default:
			http.NotFound(w, r)
		}
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	app, err := executeJavascript(t, "--targets", server.URL, "--client-p12-base64-env-var", "TEST_JS_P12", "--client-p12-password-env-var", "TEST_JS_PASSWORD", "--fetch-source-maps")
	if err != nil {
		t.Fatal(err)
	}
	report := app.OutputSignal.Content.(enumerate.EnumerateJavascriptReport)
	if len(report.Errors) != 0 {
		t.Fatalf("enumeration failed: %v", report.Errors)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/", "/main.js", "/assets/chunk-abc.js", "/main.js.map", "/assets/chunk-abc.js.map"} {
		if !seen[path] {
			t.Errorf("authenticated artifact not fetched: %s", path)
		}
	}
	serialized, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"clientP12Base64EnvVar":"TEST_JS_P12"`, `"clientP12PasswordEnvVar":"TEST_JS_PASSWORD"`} {
		if !strings.Contains(string(serialized), expected) {
			t.Errorf("missing environment name: %s", expected)
		}
	}
	if strings.Contains(string(serialized), password) || strings.Contains(string(serialized), encoded) {
		t.Fatal("credential leaked into report")
	}
}

func TestJavascriptClientCertificateBlocksOtherOrigins(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
	}))
	defer other.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL+"/redirect.js", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<script src="`+other.URL+`/external.js"></script>`)
	}))
	defer server.Close()
	encoded := clientBundle(t, "")
	for _, path := range []string{"/", "/redirect"} {
		app, err := executeJavascript(t, "--targets", server.URL+path, "--client-p12-base64", encoded)
		if err != nil {
			t.Fatal(err)
		}
		report := app.OutputSignal.Content.(enumerate.EnumerateJavascriptReport)
		if !strings.Contains(strings.Join(report.Errors, " "), "outside the explicit HTTPS targets") {
			t.Fatalf("expected blocked destination: %v", report.Errors)
		}
	}
	if reached.Load() != 0 {
		t.Fatal("request escaped the explicit target origins")
	}
}

func TestJavascriptClientCertificateValidation(t *testing.T) {
	for _, args := range [][]string{
		{"--targets", "http://example.com", "--client-p12-base64", "invalid"},
		{"--targets", "https://example.com", "--client-p12-base64", "invalid"},
		{"--targets", "https://example.com", "--client-p12-password", "orphan"},
		{"--targets", "https://example.com", "--client-p12-base64", "value", "--client-p12-base64-env-var", "TEST_JS_P12"},
	} {
		if _, err := executeJavascript(t, args...); err == nil {
			t.Fatalf("invalid credential flags accepted: %v", args)
		}
	}
}
