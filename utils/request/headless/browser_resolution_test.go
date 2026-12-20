package headless

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
)

// Run explicitly in a Linux ARM64 container with Chromium runtime libraries.
// This exercises the real download, archive layout, executable and CDP connection.
func TestBrowserDownloadARM64Integration(t *testing.T) {
	if os.Getenv("WEBSCAN_TEST_BROWSER_DOWNLOAD") != "1" {
		t.Skip("requires an explicit browser download integration run")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		t.Fatal("requires Linux ARM64")
	}
	// Finding an executable is not proof that it works with Rod (for example,
	// Snap Chromium). An unusable browser on PATH must not block the download.
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "invoked")
	t.Setenv("WEBSCAN_BROWSER_TEST_MARKER", marker)
	if err := os.WriteFile(filepath.Join(binDir, "chrome"), []byte("#!/bin/sh\ntouch \"$WEBSCAN_BROWSER_TEST_MARKER\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	previous := launcher.DefaultBrowserDir
	launcher.DefaultBrowserDir = t.TempDir()
	t.Cleanup(func() { launcher.DefaultBrowserDir = previous })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>ARM64 browser works</title></head><body>ok</body></html>"))
	}))
	defer server.Close()
	missing := "/missing/headless-shell/run.sh"
	requester := &Requester{PathToBrowser: &missing}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := requester.InitializeBrowser(ctx); err != nil {
		t.Fatal(err)
	}
	defer requester.Close(context.Background())
	page, err := requester.Browser.Page(proto.TargetCreateTarget{URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := page.WaitLoad(); err != nil {
		t.Fatal(err)
	}
	info, err := page.Info()
	if err != nil {
		t.Fatal(err)
	}
	if info.Title != "ARM64 browser works" {
		t.Fatalf("unexpected rendered page title: %q", info.Title)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("unexpected invocation of browser on PATH: %v", err)
	}
}

func TestConfigureBrowserDownload(t *testing.T) {
	browser := launcher.NewBrowser()
	cache := browser.Dir()
	configureBrowserDownload(browser, "linux", "arm64")
	if len(browser.Hosts) != 1 {
		t.Fatal("ARM64 must not use unsupported snapshot hosts")
	}
	if got := browser.Hosts[0](browser.Revision); got != "https://cdn.playwright.dev/builds/chromium/1124/chromium-linux-arm64.zip" {
		t.Fatalf("unexpected ARM64 download URL: %s", got)
	}
	if browser.Dir() != cache {
		t.Fatal("existing browser cache must remain usable")
	}
	for _, platform := range [][2]string{{"linux", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"}} {
		t.Run(platform[0]+"_"+platform[1], func(t *testing.T) {
			browser := launcher.NewBrowser()
			before := append([]launcher.Host(nil), browser.Hosts...)
			configureBrowserDownload(browser, platform[0], platform[1])
			if len(browser.Hosts) != len(before) {
				t.Fatal("changed download hosts for an unaffected platform")
			}
			for i, host := range before {
				if browser.Hosts[i](browser.Revision) != host(browser.Revision) {
					t.Fatal("changed download URL for an unaffected platform")
				}
			}
		})
	}
}
