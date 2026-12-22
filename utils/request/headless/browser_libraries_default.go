//go:build !browserlibs || !linux || !arm64

package headless

func embeddedBrowserLibraryEnvironment() ([]string, func(), error) {
	return nil, func() {}, nil
}
