package headless

import (
	"fmt"

	"github.com/go-rod/rod/lib/launcher"
)

func installedBrowserPath(configured string, lookPath func() (string, bool)) string {
	if configured != "" {
		return configured
	}
	if path, found := lookPath(); found {
		return path
	}
	return ""
}

func configureBrowserDownload(browser *launcher.Browser, goos, goarch string) {
	if goos != "linux" || goarch != "arm64" {
		return
	}
	// Rod v0.116.2 has no Linux ARM64 Google/NPM snapshot mapping, and its
	// legacy Playwright Azure endpoint no longer serves this build. Use the
	// official Playwright CDN with the same pinned revision and archive layout.
	// Keep Rod's cache directory unchanged so existing downloads remain usable.
	browser.Hosts = []launcher.Host{func(_ int) string {
		return fmt.Sprintf("https://cdn.playwright.dev/builds/chromium/%d/chromium-linux-arm64.zip", launcher.RevisionPlaywright)
	}}
}
