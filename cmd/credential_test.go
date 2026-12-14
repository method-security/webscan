package cmd

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	fern "github.com/Method-Security/webscan/generated/go/pentest"
	"github.com/Method-Security/webscan/internal/pentest/credential"
)

func TestCredentialCommand(t *testing.T) {
	for _, scenario := range []string{"live", "redirect", "out-of-scope"} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/gitlab/api/v4/user" || r.Header.Get("Authorization") != "Bearer fixture-token" {
					t.Error("unexpected credential request")
				}
				if scenario == "redirect" {
					http.Redirect(w, r, "/signin", http.StatusFound)
					return
				}
				_, _ = io.WriteString(w, `{"id":5,"username":"fixture"}`)
			}))
			server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
			server.StartTLS()
			defer server.Close()
			old := http.DefaultTransport
			http.DefaultTransport = server.Client().Transport
			t.Cleanup(func() { http.DefaultTransport = old })
			t.Setenv(credential.CandidateEnv, "fixture-token")
			app := NewWebScan("test")
			app.InitRootCommand()
			app.InitPentestCommand()
			app.RootCmd.PersistentPostRunE = nil
			allowed := server.URL
			if scenario == "out-of-scope" {
				allowed = "https://elsewhere.example"
			}
			args := []string{"pentest", "credential", "gitlab", "--gitlab-origin", server.URL + "/gitlab", "--candidate-reference", "fixture", "--client-pem", clientPEM(t), "--client-certificate-targets", allowed}
			if scenario == "live" {
				if err := os.Unsetenv(credential.CandidateEnv); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--access-token", "fixture-token")
			}
			app.RootCmd.SetArgs(args)
			if err := app.RootCmd.Execute(); err != nil {
				t.Fatal(err)
			}
			report, ok := app.OutputSignal.Content.(*fern.CredentialCheckReport)
			if !ok {
				t.Fatalf("missing credential check report: %T", app.OutputSignal.Content)
			}
			want := credential.Live
			wantCalls := int32(1)
			if scenario == "out-of-scope" {
				wantCalls = 0
			}
			if scenario != "live" {
				want = credential.Unknown
			}
			if calls.Load() != wantCalls || report.Result.Status != want || *report.Config.Source != "fixture" {
				t.Fatalf("calls=%d status=%s", calls.Load(), report.Result.Status)
			}
		})
	}
}

func TestCredentialProviderFlags(t *testing.T) {
	expected := map[string]string{
		"openrouter": "api-key", "huggingface": "access-token", "litellm": "api-key proxy-url", "replicate": "api-token",
		"openai": "api-key", "gemini": "api-key", "anthropic": "api-key",
		"slack": "access-token", "hubspot": "access-token", "datadog": "api-key site", "npm": "access-token registry-url", "vault": "vault-token vault-url namespace", "jira": "api-token site-url email", "sendgrid": "api-key region", "salesforce": "access-token instance-url", "dataverse": "access-token environment-url",
		"aws":        "access-key-id secret-access-key session-token",
		"azure":      "tenant-id client-id client-secret",
		"gcp":        "access-token client-email private-key private-key-id",
		"github":     "access-token",
		"gitlab":     "access-token gitlab-origin",
		"cloudflare": "api-token",
		"alibaba":    "access-key-id access-key-secret security-token",
	}
	app := NewWebScan("test")
	root := app.credentialCommand()
	if len(root.Commands()) != len(expected) {
		t.Fatalf("unexpected provider commands: %d", len(root.Commands()))
	}
	for name, flags := range expected {
		cmd, _, err := root.Find([]string{name})
		if err != nil || cmd.Name() != name {
			t.Fatalf("missing %s command", name)
		}
		for _, flag := range strings.Fields(flags) {
			if cmd.Flags().Lookup(flag) == nil {
				t.Errorf("%s missing %s", name, flag)
			}
		}
		if cmd.Flags().NFlag() != 0 || cmd.Flags().Lookup("provider") != nil || (name != "gitlab" && cmd.Flags().Lookup("gitlab-origin") != nil) {
			t.Errorf("unexpected flags for %s", name)
		}
	}
}
