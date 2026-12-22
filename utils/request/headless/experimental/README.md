# Local ARM64 browser-library experiment

This is an opt-in prototype, not a release-ready dependency distribution. Build
with `-tags browserlibs` on Linux ARM64. Other builds retain the existing behavior.

The bundle contains 47 shared libraries missing from Courier 0.1.38, two Open Sans
fonts, and a minimal fontconfig file. Chromium itself is NOT embedded: Webscan's
existing Rod download/cache remains in use. The archive is extracted into a private
temporary directory, passed only to the browser process through LD_LIBRARY_PATH
and FONTCONFIG_FILE, and removed when the owned browser closes or launch fails.

## Test environment

- Source base: a87df6bc203a9fc3322307b9d615ee0646efc771 (origin/develop).
- Local Linux ARM64 Docker, non-root user 65532.
- Unmodified runtime: `008971672637.dkr.ecr.us-east-1.amazonaws.com/courier-jackal:0.1.38`.
- Pulled image digest: `sha256:6109047945520c838ef470256fa70f6fa17256b2e94c0c997a1c7e08b4cb8d72`.
- Rod browser: existing Playwright Chromium ARM64 build 1124, cache revision 1321438.
- Build: Go 1.27 Alpine 3.24, CGO enabled, static external linking.
- Target: local Python HTTP server on 127.0.0.1:8765, with JavaScript changing the
  title and body text, plus a link to a second fixture page. No external targets scanned.

The donor container is a separate copy of the Courier image. Packages were installed
ONLY there to obtain libraries; the runtime container received no package installation.
`donor-packages.txt` records its package versions. `browser-dependencies.txt` records
the downloaded Chromium's ELF dependency closure. Existing runtime library names
were excluded; `libudev.so.1` was then included because Chromium loads it dynamically.
OpenSans-Regular.ttf, OpenSans-Bold.ttf, and fonts.conf were added after visual
inspection showed that library-only screenshots lacked text.

## Results

| Case | Result |
| --- | --- |
| Unmodified Webscan in unmodified Courier | Reproduced missing libgobject; empty result |
| Only libgobject supplied | Next failure: missing libglib |
| ELF library closure only | Chromium aborted on dynamically loaded libudev |
| Libraries plus libudev | HTML/JavaScript capture worked; screenshot lacked fonts |
| Libraries plus fonts/config embedded in Webscan | HTML/JavaScript capture and readable screenshot worked |

- Final archive: 9,001,942 bytes (8.59 MiB).
- Extracted payload: 25,199,082 bytes (24.03 MiB).
- Baseline binary: 217,784,336 bytes.
- Experimental binary: 226,791,624 bytes.
- Increase: 9,007,288 bytes (8.59 MiB / 4.14%).
- Witness: HTTP 200, title `Embedded libraries work`, rendered body marker
  `JS_RENDERED_OK`, PNG screenshot 10,716 bytes, no report errors.
- Linux ARM64 headless package tests pass with the experimental build tag.
- Spider: HEADLESS crawl discovered `/next.html`, with no report errors.
- Full `./godelw verify` passed (lint, formatting, module/license checks, build,
  and repository tests). This default check does not exercise the opt-in Linux
  bundle; the separate Linux ARM64 test invocation above does.
- After capture/crawl, extracted library directories were removed. The runtime
  still had no system libgobject installed and ran as UID 65532 throughout.

Local binaries, fixture, reports, screenshots, and verification logs are under
`/tmp/webscan-library-test`. They are experiment artifacts, not production deployment.

## Build and exercise

Generate the ignored library archive first (Docker and ECR authentication required):

```sh
python3 utils/request/headless/experimental/generate-bundle.py
```

The script uses a disposable donor, records the resolved package versions, and
produces a deterministic archive for the resolved payload. Exact package pins
must remain available in the Wolfi repository; transitive dependencies also need
locking before this becomes a release pipeline.

In the Linux ARM64 builder with gcc and musl-dev installed:

```sh
CGO_ENABLED=1 go build -tags browserlibs \
  -ldflags '-linkmode external -extldflags -static' -o webscan-bundled .
go test -tags browserlibs ./utils/request/headless
```

Run the binary in the unmodified Courier image with the local fixture reachable:

```sh
webscan-bundled discover witness --target http://127.0.0.1:8765 \
  --request-method HEADLESS --headless-path /headless-shell/run.sh \
  --screenshot=true --timeout 45 --output json --output-file result.json
```

## Independent isolation audit

A second, fresh Courier container mounted only the baseline binary, bundled binary,
read-only fixture HTML, and an initially empty output directory. No donor libraries,
browser archive, source tree, or original test directory were mounted. It started
without a browser cache, LD_LIBRARY_PATH, FONTCONFIG_FILE, or system libgobject.
It ran as UID 65532 with 1 GiB RAM and 0.5 CPU limits.

The baseline downloaded Chromium, then failed on libgobject. External networking
was disconnected. The bundled binary then captured the fixture in 4.08 seconds,
with HTTP 200, the JavaScript-updated title and h1 DOM element, and a readable PNG.
Live `/proc/<pid>/maps` confirmed Chromium loaded all 47 bundled libraries and the
two fonts from `/tmp/webscan-browser-libs-*`. That directory was removed afterward.
Finally, the baseline binary failed on libgobject again in the same container,
confirming the successful run had not installed libraries into the system.

Audit reports, process mapping evidence, and PNG:
`/tmp/webscan-library-audit-output/`.

## Limits before release

Only this Wolfi ARM64 runtime and local HTTP fixtures were tested. This is not a
portable Linux bundle or proof of full browser compatibility. AMD64, other libc
versions, HTTPS, browser updates, and broader font coverage require validation.
The extraction runs per browser rather than using a persistent library cache.
Pin/reproduce the donor packages and browser revision, collect redistribution
licenses/notices, and integrate artifact generation/update handling before shipping.
Chromium still downloads when absent, so this does not eliminate download disk use.
