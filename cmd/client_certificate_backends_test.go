package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	nuclei "github.com/Method-Security/webscan/generated/go/common/nuclei"
	discover "github.com/Method-Security/webscan/generated/go/discover"
	appconfig "github.com/Method-Security/webscan/internal/config"
	nucleireport "github.com/Method-Security/webscan/utils/nuclei/report"
	nucleirunner "github.com/Method-Security/webscan/utils/nuclei/runner"
)

func TestClientCertificateAllCommandsInheritFlags(t *testing.T) {
	app := NewWebScan("test")
	app.InitRootCommand()
	app.InitDiscoverCommand()
	app.InitEnumerateCommand()
	app.InitPentestCommand()
	for _, path := range [][]string{
		{"discover", "application"}, {"discover", "saas"},
		{"enumerate", "api-application", "graphql"}, {"enumerate", "api-application", "swagger"},
		{"enumerate", "kube"}, {"enumerate", "cms", "wordpress", "plugins"},
		{"enumerate", "cms", "drupal", "modules"}, {"enumerate", "general", "ratelimit"},
		{"enumerate", "container-registry", "docker"}, {"enumerate", "javascript"},
		{"pentest", "application", "dast"}, {"pentest", "application", "scan", "cve"},
		{"pentest", "cms", "wordpress", "plugin-deploy"}, {"pentest", "waf", "detect"},
	} {
		command, _, err := app.RootCmd.Find(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, flag := range []string{"client-pem", "client-pem-env-var", "client-p12-base64", "client-p12-password", "client-certificate-targets"} {
			if command.InheritedFlags().Lookup(flag) == nil {
				t.Errorf("%v missing %s", path, flag)
			}
		}
	}
}

func TestNucleiClientCertificateHTTPAndRaw(t *testing.T) {
	var authenticated, escaped atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		escaped.Add(1)
	}))
	defer other.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authenticated.Add(1)
		if len(r.TLS.PeerCertificates) == 0 {
			t.Error("Nuclei omitted client certificate")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "mtls-ok")
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	ctx, err := appconfig.WithClientCertificate(context.Background(), clientBundle(t, ""), "", []string{server.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []bool{false, true} {
		request := "    method: GET\n    path:\n      - '{{BaseURL}}/'\n      - '{{BaseURL}}/redirect'\n    redirects: true\n"
		if raw {
			request = "    raw:\n      - |+\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n        Connection: close\n\n    unsafe: true\n"
		}
		template := "id: mtls-local\ninfo:\n  name: local mTLS check\n  author: webscan\n  severity: info\nhttp:\n  -\n" + request + "    matchers:\n      - type: word\n        words: ['mtls-ok']\n"
		before := authenticated.Load()
		cfg := nucleirunner.Config{
			Targets: []string{server.URL}, RunMode: nuclei.NucleiRunModeScan,
			TemplateFS: []fs.FS{fstest.MapFS{"mtls.yaml": &fstest.MapFile{Data: []byte(template)}}},
			Timeout:    5, GlobalTimeout: 20, Threads: 1,
		}
		results, err := nucleirunner.Run(ctx, cfg, nucleireport.NewBuilder(cfg.Targets, false))
		if err != nil {
			t.Fatalf("raw=%v: %v", raw, err)
		}
		if authenticated.Load() == before || len(results) == 0 {
			t.Fatalf("raw=%v: no authenticated finding (requests=%d results=%d)", raw, authenticated.Load()-before, len(results))
		}
	}
	if escaped.Load() != 0 {
		t.Fatal("Nuclei followed a redirect outside the certificate scope")
	}
}

func TestGraphQLClientCertificate(t *testing.T) {
	var authenticated atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authenticated.Add(1)
		if len(r.TLS.PeerCertificates) == 0 {
			t.Error("GraphQL omitted client certificate")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"hello":"world"}}`)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	app := NewWebScan("test")
	app.InitRootCommand()
	app.InitEnumerateCommand()
	app.RootCmd.PersistentPostRunE = nil
	var output bytes.Buffer
	app.RootCmd.SetOut(&output)
	app.RootCmd.SetErr(&output)
	app.RootCmd.SetArgs([]string{"enumerate", "api-application", "graphql", "--target", server.URL, "--query", "{hello}", "--client-p12-base64", clientBundle(t, "")})
	if err := app.RootCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if authenticated.Load() != 1 {
		t.Fatalf("GraphQL did not authenticate: %v", app.OutputSignal.Content)
	}
}

func TestHeadlessClientCertificate(t *testing.T) {
	browserPath := os.Getenv("WEBSCAN_TEST_CHROME")
	if browserPath == "" {
		t.Skip("set WEBSCAN_TEST_CHROME to run the real browser mTLS test")
	}
	if !filepath.IsAbs(browserPath) {
		t.Fatal("WEBSCAN_TEST_CHROME must be an absolute path")
	}
	var authenticated atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authenticated.Add(1)
		if len(r.TLS.PeerCertificates) == 0 {
			t.Error("browser bridge omitted client certificate")
		}
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, `document.title="mtls-rendered";`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><script src="/app.js"></script></head><body>authenticated</body></html>`)
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	app, _, err := executeDiscover(t, "page", "--target", server.URL, "--request-method", "HEADLESS", "--headless-path", browserPath, "--client-p12-base64", clientBundle(t, ""), "--timeout", "15", "--min-dom-stabalize-time", "0")
	if err != nil {
		t.Fatal(err)
	}
	report := app.OutputSignal.Content.(*discover.DiscoverPageReport)
	if len(report.Errors) != 0 || authenticated.Load() < 2 {
		t.Fatalf("browser mTLS failed: %v (requests=%d)", report.Errors, authenticated.Load())
	}
	serialized, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serialized), "mtls-rendered") {
		t.Fatal("browser did not execute authenticated JavaScript")
	}
}
