//go:build browserlibs && linux && arm64

package headless

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedBrowserLibrariesExtractionAndCleanup(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "/existing")
	env, cleanup, err := embeddedBrowserLibraryEnvironment()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var libraryPath, fontConfig string
	for _, entry := range env {
		if strings.HasPrefix(entry, "LD_LIBRARY_PATH=") {
			libraryPath = strings.TrimPrefix(entry, "LD_LIBRARY_PATH=")
		}
		if strings.HasPrefix(entry, "FONTCONFIG_FILE=") {
			fontConfig = strings.TrimPrefix(entry, "FONTCONFIG_FILE=")
		}
	}
	if !strings.HasSuffix(libraryPath, ":/existing") {
		t.Fatalf("existing library path not preserved: %q", libraryPath)
	}
	dir := strings.TrimSuffix(libraryPath, ":/existing")
	for _, name := range []string{"libgobject-2.0.so.0", "libglib-2.0.so.0", "libudev.so.1", "fonts.conf", "OpenSans-Regular.ttf"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if fontConfig != filepath.Join(dir, "fonts.conf") {
		t.Fatalf("unexpected font config %q", fontConfig)
	}
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("extracted bundle not removed: %v", err)
	}
	if os.Getenv("LD_LIBRARY_PATH") != "/existing" {
		t.Fatal("parent environment was modified")
	}
}
