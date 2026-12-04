package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	common "github.com/Method-Security/webscan/generated/go/common"
	discover "github.com/Method-Security/webscan/generated/go/discover"
	appconfig "github.com/Method-Security/webscan/internal/config"
	standardhelpers "github.com/Method-Security/webscan/utils/request/standard/helpers"
	"software.sslmate.com/src/go-pkcs12"
)

func clientBundle(t *testing.T, password string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "webscan-test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := pkcs12.Modern.Encode(key, cert, nil, password)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(bundle)
}

func TestCombinedPEMClientCertificate(t *testing.T) {
	ctx, err := appconfig.WithClientCertificate(context.Background(), clientBundle(t, ""), "", []string{"https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	identity := appconfig.GetClientCertificate(ctx).TLSIdentity()
	keyDER, err := x509.MarshalPKCS8PrivateKey(identity.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: identity.Certificate[0]}))
	combined := keyPEM + certPEM
	t.Setenv("TEST_CLIENT_PEM", combined)
	var authenticated atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "webscan-test-client" {
			t.Error("client identity was not presented")
		}
		authenticated.Add(1)
		_, _ = io.WriteString(w, "authenticated")
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	for _, flags := range [][]string{{"--client-pem", combined}, {"--client-pem-env-var", "TEST_CLIENT_PEM"}} {
		app, logs, err := executeDiscover(t, append([]string{"request", "--target", server.URL, "--retries", "0"}, flags...)...)
		if err != nil {
			t.Fatal(err)
		}
		report := app.OutputSignal.Content.(*discover.DiscoverRequestReport)
		if len(report.Errors) != 0 {
			t.Fatalf("PEM mTLS failed: %v", report.Errors)
		}
		serialized, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(serialized)+logs, "PRIVATE KEY") || strings.Contains(string(serialized)+logs, base64.StdEncoding.EncodeToString(keyDER)) {
			t.Fatal("private key leaked into output")
		}
		if flags[0] == "--client-pem-env-var" && (report.Config.ClientPemEnvVar == nil || *report.Config.ClientPemEnvVar != "TEST_CLIENT_PEM") {
			t.Fatal("missing PEM environment-variable name")
		}
	}
	if authenticated.Load() != 2 {
		t.Fatalf("expected two authenticated requests, got %d", authenticated.Load())
	}
	for _, flags := range [][]string{
		{"--client-pem", ""},
		{"--client-pem", certPEM},
		{"--client-pem", keyPEM},
		{"--client-pem", combined, "--client-pem-env-var", "TEST_CLIENT_PEM"},
		{"--client-pem", combined, "--client-p12-base64", "unused"},
		{"--client-pem", combined, "--client-p12-password", "unused"},
	} {
		if _, _, err := executeDiscover(t, append([]string{"request", "--target", server.URL}, flags...)...); err == nil {
			t.Fatal("invalid or conflicting PEM input accepted")
		}
	}
}

func executeDiscover(t *testing.T, args ...string) (*WebScan, string, error) {
	t.Helper()
	app := NewWebScan("test")
	app.InitRootCommand()
	app.InitDiscoverCommand()
	// Inspect the report without the output writer touching stdout or disk.
	app.RootCmd.PersistentPostRunE = nil
	var output bytes.Buffer
	app.RootCmd.SetOut(&output)
	app.RootCmd.SetErr(&output)
	app.RootCmd.SetArgs(append([]string{"discover"}, args...))
	err := app.RootCmd.Execute()
	return app, output.String(), err
}

func TestDiscoverClientCertificateFlagsInherited(t *testing.T) {
	for _, name := range []string{"application", "directory", "page", "request", "probe", "route", "saas", "wordlist", "witness"} {
		t.Run(name, func(t *testing.T) {
			_, help, err := executeDiscover(t, name, "--help")
			if err != nil || !strings.Contains(help, "--client-p12-base64") || !strings.Contains(help, "--client-p12-password") {
				t.Fatalf("missing inherited flags: %v\n%s", err, help)
			}
		})
	}
}

func TestDiscoverRequestClientCertificate(t *testing.T) {
	for _, password := range []string{"", " whitespace-sensitive password "} {
		t.Run(password, func(t *testing.T) {
			encoded := clientBundle(t, password)
			var authenticated atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.CommonName != "webscan-test-client" {
					t.Error("client identity was not presented")
				}
				authenticated.Add(1)
				_, _ = io.WriteString(w, "authenticated")
			}))
			server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			defer server.Close()
			args := []string{"request", "--target", server.URL, "--client-p12-base64", encoded, "--retries", "0"}
			if password != "" {
				args = append(args, "--client-p12-password", password)
			}
			app, logs, err := executeDiscover(t, args...)
			if err != nil {
				t.Fatal(err)
			}
			report, ok := app.OutputSignal.Content.(*discover.DiscoverRequestReport)
			if !ok || len(report.Errors) > 0 || authenticated.Load() != 1 {
				t.Fatalf("mTLS request failed: %+v", app.OutputSignal.Content)
			}
			serialized, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{encoded, password} {
				if secret != "" && (strings.Contains(string(serialized), secret) || strings.Contains(logs, secret)) {
					t.Fatal("client credential appeared in report or logs")
				}
			}
			app, _, err = executeDiscover(t, "request", "--target", server.URL, "--retries", "0")
			if err != nil {
				t.Fatal(err)
			}
			if report := app.OutputSignal.Content.(*discover.DiscoverRequestReport); len(report.Errors) == 0 {
				t.Fatal("server accepted request without client identity")
			}
			app, _, err = executeDiscover(t, append(args, "--verify-tls")...)
			if err != nil {
				t.Fatal(err)
			}
			if report := app.OutputSignal.Content.(*discover.DiscoverRequestReport); len(report.Errors) == 0 {
				t.Fatal("server certificate verification was bypassed")
			}
		})
	}
}

func TestDiscoverClientCertificateErrors(t *testing.T) {
	encoded := clientBundle(t, "correct-password")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"password only", []string{"request", "--target", "https://example.com", "--client-p12-password", "private-password"}, "requires --client-p12-base64"},
		{"bad base64", []string{"request", "--target", "https://example.com", "--client-p12-base64", "secret-invalid!"}, "base64-encoded"},
		{"not PKCS12", []string{"request", "--target", "https://example.com", "--client-p12-base64", "bm90LWEtYnVuZGxl"}, "check its format and password"},
		{"bad password", []string{"request", "--target", "https://example.com", "--client-p12-base64", encoded, "--client-p12-password", "private-password"}, "check its format and password"},
		{"browser", []string{"page", "--target", "https://example.com", "--client-p12-base64", encoded}, "require --request-method STANDARD"},
		{"nuclei", []string{"application", "--targets", "https://example.com", "--client-p12-base64", encoded}, "not supported"},
		{"saas", []string{"saas", "--client-p12-base64", encoded}, "not supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, output, err := executeDiscover(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			for _, secret := range []string{encoded, "private-password", "secret-invalid!"} {
				if strings.Contains(output, secret) || strings.Contains(err.Error(), secret) {
					t.Fatal("error disclosed client credential input")
				}
			}
		})
	}
}

func TestClientCertificateScopeAndReusableTransport(t *testing.T) {
	var unexpected atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { unexpected.Add(1) }))
	defer other.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	ctx, err := appconfig.WithClientCertificate(context.Background(), clientBundle(t, ""), "", []string{server.URL})
	if err != nil {
		t.Fatal(err)
	}
	config := common.SendHttpRequestConfig{Request: &common.HttpRequest{Method: common.HttpMethodGet}, Timeout: 5, MaxRedirects: 3}
	ctx = standardhelpers.WithReusableClient(ctx, config)
	for i := 0; i < 2; i++ {
		resp, _, err := standardhelpers.SendHTTPRequest(ctx, server.URL, nil, nil, config)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	for _, target := range []string{server.URL + "/redirect", other.URL, "http://" + strings.TrimPrefix(server.URL, "https://")} {
		if _, _, err := standardhelpers.SendHTTPRequest(ctx, target, nil, nil, config); err == nil || !strings.Contains(err.Error(), "outside the explicit HTTPS targets") {
			t.Fatalf("expected origin restriction, got %v", err)
		}
	}
	if unexpected.Load() != 0 {
		t.Fatal("out-of-scope destination received a request")
	}
	proxy := "https://proxy.example.com"
	config.HttpProxy = &proxy
	if _, _, err := standardhelpers.SendHTTPRequest(ctx, server.URL, nil, nil, config); err == nil || !strings.Contains(err.Error(), "HTTPS proxies") {
		t.Fatalf("expected HTTPS proxy rejection, got %v", err)
	}
}

func TestClientCertificateRequiresPrivateKey(t *testing.T) {
	ctx, err := appconfig.WithClientCertificate(context.Background(), clientBundle(t, ""), "", []string{"https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	identity := appconfig.GetClientCertificate(ctx).TLSIdentity()
	cert, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{cert}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appconfig.WithClientCertificate(context.Background(), base64.StdEncoding.EncodeToString(bundle), "", []string{"https://example.com"}); err == nil {
		t.Fatal("certificate-only bundle must not be accepted as a client identity")
	}
}

func TestClientCertificateOriginScope(t *testing.T) {
	ctx, err := appconfig.WithClientCertificate(context.Background(), clientBundle(t, ""), "", []string{"https://EXAMPLE.com", "https://second.example.com:8443"})
	if err != nil {
		t.Fatal(err)
	}
	identity := appconfig.GetClientCertificate(ctx)
	for _, target := range []string{"https://example.com/path", "https://example.com:443", "https://second.example.com:8443"} {
		if !identity.Allows(target) {
			t.Errorf("expected explicit origin to be allowed: %s", target)
		}
	}
	for _, target := range []string{"http://example.com", "https://example.com:8443", "https://sub.example.com", "https://example.com.evil.test"} {
		if identity.Allows(target) {
			t.Errorf("unexpected origin allowed: %s", target)
		}
	}
}

func TestClientCertificateBrowserModesRejected(t *testing.T) {
	for _, command := range []string{"page", "probe", "route", "witness"} {
		for _, method := range []string{"HEADLESS", "BROWSERBASE"} {
			t.Run(command+method, func(t *testing.T) {
				_, _, err := executeDiscover(t, command, "--request-method", method, "--client-p12-base64", "unused")
				if err == nil || !strings.Contains(err.Error(), "require --request-method STANDARD") {
					t.Fatalf("expected unsupported browser mode error, got %v", err)
				}
			})
		}
		_, help, err := executeDiscover(t, command, "--help")
		if err != nil || !strings.Contains(help, "browserbase") {
			t.Fatalf("Browserbase missing from CLI: %v", err)
		}
	}
}

func TestClientCertificateEnvironment(t *testing.T) {
	password := " environment password "
	encoded := clientBundle(t, password)
	t.Setenv("TEST_CLIENT_BUNDLE", encoded)
	t.Setenv("TEST_CLIENT_PASSWORD", password)
	var authenticated atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authenticated.Add(1)
		_, _ = io.WriteString(w, "authenticated")
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	app, _, err := executeDiscover(t, "request", "--target", server.URL, "--client-p12-base64-env-var", "TEST_CLIENT_BUNDLE", "--client-p12-password-env-var", "TEST_CLIENT_PASSWORD", "--retries", "0")
	if err != nil || authenticated.Load() != 1 {
		t.Fatalf("environment identity failed: %v", err)
	}
	report := app.OutputSignal.Content.(*discover.DiscoverRequestReport)
	if report.Config.ClientP12Base64EnvVar == nil || *report.Config.ClientP12Base64EnvVar != "TEST_CLIENT_BUNDLE" || report.Config.ClientP12PasswordEnvVar == nil || *report.Config.ClientP12PasswordEnvVar != "TEST_CLIENT_PASSWORD" {
		t.Fatal("signal did not record environment-variable names")
	}
	serialized, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serialized), password) || strings.Contains(string(serialized), encoded) {
		t.Fatal("credential leaked into signal")
	}
	_, _, err = executeDiscover(t, "request", "--target", server.URL, "--client-p12-base64", "invalid!")
	if err == nil || !strings.Contains(err.Error(), "base64-encoded") {
		t.Fatalf("explicit value was not validated: %v", err)
	}
}

func TestClientCertificateRequiredEnvironmentMissing(t *testing.T) {
	t.Setenv("TEST_CLIENT_BUNDLE", "")
	t.Setenv("TEST_CLIENT_PASSWORD", "")
	_, _, err := executeDiscover(t, "request", "--target", "https://example.com", "--client-p12-base64-env-var", "TEST_CLIENT_BUNDLE", "--client-p12-password-env-var", "TEST_CLIENT_PASSWORD")
	if err == nil {
		t.Fatal("empty environment identity accepted")
	}
}

func TestClientCertificateEnvironmentValidation(t *testing.T) {
	for _, args := range [][]string{
		{"--client-p12-base64-env-var", ""},
		{"--client-p12-base64-env-var", "WEBSCAN_TEST_UNSET_IDENTITY"},
		{"--client-p12-base64", "value", "--client-p12-base64-env-var", "TEST_CLIENT_BUNDLE"},
	} {
		_, _, err := executeDiscover(t, append([]string{"request", "--target", "https://example.com"}, args...)...)
		if err == nil {
			t.Fatal("invalid environment flags accepted")
		}
	}
}

func TestClientCertificateRejectsNonHTTPSTargetsInSignal(t *testing.T) {
	encoded := clientBundle(t, "")
	for _, target := range []string{"http://127.0.0.1:1", "example.com", "example.com:443", "//example.com", "ftp://example.com"} {
		t.Run(target, func(t *testing.T) {
			targets := []string{target}
			if _, err := appconfig.WithClientCertificate(context.Background(), encoded, "", targets); err == nil {
				t.Fatal("non-HTTPS target accepted")
			}
			if targets[0] != target {
				t.Fatal("target was rewritten")
			}
			app := NewWebScan("test")
			app.InitRootCommand()
			app.InitDiscoverCommand()
			path := filepath.Join(t.TempDir(), "signal.json")
			var output bytes.Buffer
			app.RootCmd.SetOut(&output)
			app.RootCmd.SetErr(&output)
			app.RootCmd.SetArgs([]string{"discover", "request", "--target", target, "--client-p12-base64", encoded, "--output", "signal", "--output-file", path})
			if err := app.RootCmd.Execute(); err == nil {
				t.Fatal("expected CLI failure")
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var signal struct {
				Status       int    `json:"status"`
				ErrorMessage string `json:"error_message"`
			}
			if err := json.Unmarshal(data, &signal); err != nil {
				t.Fatal(err)
			}
			if signal.Status != 1 || !strings.Contains(signal.ErrorMessage, "explicit https:// target") {
				t.Fatalf("missing HTTPS validation error in signal: %s", data)
			}
			if strings.Contains(string(data), encoded) {
				t.Fatal("bundle leaked into signal")
			}
		})
	}
}

func TestProbeClientCertificateSkipsHTTPTargets(t *testing.T) {
	var httpRequests, httpsRequests atomic.Int32
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpRequests.Add(1)
		_, _ = io.WriteString(w, "plain HTTP")
	}))
	defer httpServer.Close()
	httpsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpsRequests.Add(1)
		_, _ = io.WriteString(w, "authenticated")
	}))
	httpsServer.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS12}
	httpsServer.StartTLS()
	defer httpsServer.Close()
	encoded := clientBundle(t, "")
	app, _, err := executeDiscover(t, "probe", "--targets", httpServer.URL+","+httpsServer.URL, "--client-p12-base64", encoded, "--retries", "0")
	if err != nil {
		t.Fatal(err)
	}
	report := app.OutputSignal.Content.(*discover.DiscoverProbeReport)
	if len(report.Errors) != 0 || httpRequests.Load() != 0 || httpsRequests.Load() == 0 {
		t.Fatalf("unexpected probe results: HTTP=%d HTTPS=%d errors=%v", httpRequests.Load(), httpsRequests.Load(), report.Errors)
	}
	if len(report.Config.Targets) != 2 || report.Config.Targets[0] != httpServer.URL {
		t.Fatalf("original targets were changed: %v", report.Config.Targets)
	}
	app, _, err = executeDiscover(t, "probe", "--targets", httpServer.URL, "--client-p12-base64", encoded)
	if err == nil || app.OutputSignal.Status != 1 || app.OutputSignal.ErrorMessage == nil || !strings.Contains(*app.OutputSignal.ErrorMessage, "explicit https:// target") {
		t.Fatalf("expected signal error for HTTP-only input: %v", err)
	}
	_, _, err = executeDiscover(t, "probe", "--targets", httpServer.URL, "--protocol", "HTTP", "--retries", "0")
	if err != nil || httpRequests.Load() == 0 {
		t.Fatalf("ordinary HTTP probing was changed: %v", err)
	}
}
