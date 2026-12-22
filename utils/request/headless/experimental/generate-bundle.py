#!/usr/bin/env python3
"""Generate the opt-in ARM64 library archive using isolated Docker containers.

Requires Docker and authentication to the Courier ECR registry. Installs packages
only in a disposable donor container, never on the host or a production worker.
Package versions are experimental; repositories must still serve these versions.
"""

from pathlib import Path
import subprocess
import tempfile
import uuid

IMAGE = (
    "008971672637.dkr.ecr.us-east-1.amazonaws.com/courier-jackal"
    "@sha256:6109047945520c838ef470256fa70f6fa17256b2e94c0c997a1c7e08b4cb8d72"
)
DEST = Path(__file__).resolve().parent


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def main():
    name = "webscan-library-donor-" + uuid.uuid4().hex[:12]
    base = run(
        "docker", "run", "--rm", "--platform", "linux/arm64",
        "--entrypoint", "python3", IMAGE, "-c",
        "import os,json; print(json.dumps(os.listdir('/usr/lib')))",
        capture_output=True,
    )
    with tempfile.TemporaryDirectory(prefix="webscan-bundle-") as scratch:
        Path(scratch, "baseline.json").write_text(base.stdout)
        try:
            run(
                "docker", "run", "-d", "--name", name, "--platform", "linux/arm64",
                "--user", "0", "--entrypoint", "/bin/sh",
                "--mount", f"type=bind,src={scratch},dst=/work",
                "--mount", f"type=bind,src={DEST},dst=/out",
                IMAGE, "-c", "sleep 1800",
            )
            run(
                "docker", "exec", name, "apk", "add", "--no-cache",
                "glib=2.91.1-r0", "pax-utils=1.3.11-r6", "chromium=149.0.7827.53-r0",
            )
            run("docker", "exec", "-i", name, "python3", "-", input=r'''
import io, json, pathlib, subprocess, tarfile, urllib.request, zipfile, gzip
work = pathlib.Path('/work')
out = pathlib.Path('/out')
url = 'https://cdn.playwright.dev/builds/chromium/1124/chromium-linux-arm64.zip'
urllib.request.urlretrieve(url, work / 'chromium.zip')
with zipfile.ZipFile(work / 'chromium.zip') as archive:
    archive.extractall(work / 'browser')
browser = work / 'browser/chrome-linux/chrome'
paths = subprocess.check_output(['lddtree', '-l', str(browser)], text=True).splitlines()
baseline = set(json.loads((work / 'baseline.json').read_text()))
files = {pathlib.Path(p).name: pathlib.Path(p) for p in paths
         if p.startswith('/usr/lib/') and pathlib.Path(p).name not in baseline}
files['libudev.so.1'] = pathlib.Path('/usr/lib/libudev.so.1')
for font in ['OpenSans-Regular.ttf', 'OpenSans-Bold.ttf']:
    files[font] = pathlib.Path('/usr/share/fonts/opensans') / font
config = (b'<?xml version="1.0"?>\n'
          b'<fontconfig><dir prefix="relative">.</dir>'
          b'<cachedir prefix="xdg">fontconfig</cachedir></fontconfig>\n')
payloads = {name: path.read_bytes() for name, path in files.items()}
payloads['fonts.conf'] = config
with (out / 'libraries.tar.gz').open('wb') as raw:
    with gzip.GzipFile(fileobj=raw, mode='wb', filename='', mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode='w') as archive:
            for name, data in sorted(payloads.items()):
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                entry.mode = 0o600
                archive.addfile(entry, io.BytesIO(data))
packages = subprocess.check_output(['apk', 'info', '-v'], text=True)
(out / 'donor-packages.txt').write_text(packages)
(out / 'browser-dependencies.txt').write_text('\n'.join(paths) + '\n')
print(json.dumps({'files': len(payloads), 'extractedBytes': sum(map(len, payloads.values())),
                  'archiveBytes': (out / 'libraries.tar.gz').stat().st_size}))
''')
        finally:
            subprocess.run(["docker", "rm", "-f", name], check=False)


if __name__ == "__main__":
    main()
