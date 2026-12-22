//go:build browserlibs && linux && arm64

package headless

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Experimental bundle for the Wolfi Courier 0.1.38 ARM64 runtime only.
// Build with -tags browserlibs; normal releases do not include this archive.
//
//go:embed experimental/libraries.tar.gz
var browserLibraries []byte

func embeddedBrowserLibraryEnvironment() ([]string, func(), error) {
	dir, err := os.MkdirTemp("", "webscan-browser-libs-")
	if err != nil {
		return nil, func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	zr, err := gzip.NewReader(bytes.NewReader(browserLibraries))
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, readErr := tr.Next()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			cleanup()
			return nil, func() {}, readErr
		}
		if h.Typeflag != tar.TypeReg || filepath.Base(h.Name) != h.Name || h.Name == "." || h.Name == ".." {
			cleanup()
			return nil, func() {}, fmt.Errorf("invalid browser library entry %q", h.Name)
		}
		f, openErr := os.OpenFile(filepath.Join(dir, h.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if openErr != nil {
			cleanup()
			return nil, func() {}, openErr
		}
		_, copyErr := io.Copy(f, tr)
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("extract browser library: copy=%v close=%v", copyErr, closeErr)
		}
	}
	env := make([]string, 0, len(os.Environ())+1)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "LD_LIBRARY_PATH=") && !strings.HasPrefix(entry, "FONTCONFIG_FILE=") {
			env = append(env, entry)
		}
	}
	path := dir
	if existing := os.Getenv("LD_LIBRARY_PATH"); existing != "" {
		path += ":" + existing
	}
	return append(env, "LD_LIBRARY_PATH="+path, "FONTCONFIG_FILE="+filepath.Join(dir, "fonts.conf")), cleanup, nil
}
