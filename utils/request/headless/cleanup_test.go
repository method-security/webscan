package headless

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	common "github.com/Method-Security/webscan/generated/go/common"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/cdp"
	"github.com/go-rod/rod/lib/launcher/flags"
)

type cleanupClient struct {
	calls      int
	err        error
	contextErr error
}

func (c *cleanupClient) Event() <-chan *cdp.Event { return nil }
func (c *cleanupClient) Call(ctx context.Context, _, method string, _ interface{}) ([]byte, error) {
	if method == "Browser.close" {
		c.calls++
		c.contextErr = ctx.Err()
	}
	return []byte(`{}`), c.err
}

func TestCloseOwnedBrowserAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &cleanupClient{}
	b := &Requester{Browser: rod.New().Client(client).Context(ctx), ownsBrowser: true}
	b.Close(ctx)
	b.Close(ctx)
	if client.calls != 1 || client.contextErr != nil {
		t.Fatalf("shutdown calls=%d context error=%v", client.calls, client.contextErr)
	}
	if b.Browser != nil || b.ownsBrowser {
		t.Fatal("ownership was not released")
	}
}

func TestClosePreservesBorrowedBrowser(t *testing.T) {
	client := &cleanupClient{}
	browser := rod.New().Client(client)
	b := &Requester{Browser: browser}
	b.Close(context.Background())
	if client.calls != 0 || b.Browser != browser {
		t.Fatal("borrowed browser was closed")
	}
}

// Opt in with an installed browser to verify real process/profile cleanup without downloads.
func TestBrowserProcessCleanup(t *testing.T) {
	path := os.Getenv("WEBSCAN_TEST_BROWSER")
	if path == "" {
		t.Skip("set WEBSCAN_TEST_BROWSER to an installed Chromium binary")
	}
	for _, failedClose := range []bool{false, true} {
		name := "normal"
		if failedClose {
			name = "cdp_failure"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b := NewRequester(10, &common.HeadlessRequestConfig{PathToBrowserShell: &path})
			if err := b.InitializeBrowser(ctx); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { b.Close(context.Background()) })
			launch := b.launcher
			profile := launch.Get(flags.UserDataDir)
			if _, err := os.Stat(profile); err != nil {
				t.Fatal(err)
			}
			if failedClose {
				b.Browser = rod.New().Client(&cleanupClient{err: errors.New("CDP unavailable")})
			}
			cancel()
			b.Close(ctx)
			// Launcher.Cleanup returns only after the child has been reaped.
			if _, err := os.Stat(profile); !os.IsNotExist(err) {
				t.Fatalf("profile remains after process cleanup: %v", err)
			}
			b.Close(ctx)
		})
	}
}

// A fake executable lets us exercise initialization failures without Chromium.
func TestInitializeBrowserCleansFailedStartup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	for _, connectFailure := range []bool{false, true} {
		name := "launch_failure"
		if connectFailure {
			name = "connection_failure"
		}
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/json/version" {
					_, _ = fmt.Fprintf(w, `{"webSocketDebuggerUrl":"ws://%s/devtools/browser/test"}`, r.Host)
				} else {
					http.Error(w, "no websocket", http.StatusServiceUnavailable)
				}
			}))
			defer server.Close()
			dir := t.TempDir()
			record := filepath.Join(dir, "profile")
			script := "#!/bin/sh\nfor arg in \"$@\"; do\ncase \"$arg\" in --user-data-dir=*) printf '%s' \"${arg#--user-data-dir=}\" > " + ("'" + strings.ReplaceAll(record, "'", "'\"'\"'") + "'") + ";; esac\ndone\n"
			if connectFailure {
				script += fmt.Sprintf("echo 'DevTools listening on ws://%s/devtools/browser/test' >&2\nexec sleep 60\n", strings.TrimPrefix(server.URL, "http://"))
			} else {
				script += "exit 1\n"
			}
			path := filepath.Join(dir, "browser")
			if err := os.WriteFile(path, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			b := NewRequester(10, &common.HeadlessRequestConfig{PathToBrowserShell: &path})
			err := b.InitializeBrowser(context.Background())
			expected := "browser launch failed"
			if connectFailure {
				expected = "browser connection failed"
			}
			if err == nil || !strings.Contains(err.Error(), expected) {
				t.Fatalf("expected %s, got %v", expected, err)
			}
			profile, err := os.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(string(profile)); !os.IsNotExist(err) {
				t.Fatalf("profile remains: %v", err)
			}
			if b.Browser != nil || b.launcher != nil || b.ownsBrowser {
				t.Fatal("failed initialization retained browser ownership")
			}
		})
	}
}
