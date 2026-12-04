# Capabilities

webscan offers a variety of scanning techniques to security teams working to gain a better handle on what web applications they have deployed across cloud providers and on-premise environments. Each of the below pages offers you an in depth look at a webscan capability related to a unique scanning technique.

- [Discover](./discover.md)
- [Enumerate](./enumerate.md)
- [Pentest](./pentest.md)


## Top Level Flags

webscan has several top level flags that can be used on any subcommand. These include:

```bash
Flags:
  -h, --help                 help for webscan
      --http-proxy string    HTTP/HTTPS proxy URL (e.g., http://proxy.example.com:8080)
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
      --socks-proxy string   SOCKS proxy URL (e.g., socks5://proxy.example.com:1080)
  -v, --verbose              Verbose output
```

## Client certificates (mutual TLS)

All discovery, enumeration, and pentest commands inherit these authentication flags:

- `--client-pem` / `--client-pem-env-var`: combined PEM text containing the client
  certificate, optional chain, and matching unencrypted private key. The environment
  flag names a variable containing the text, not a file path. Place the client certificate
  before chain certificates.
- `--client-p12-base64` / `--client-p12-base64-env-var`: a base64-encoded PKCS#12/PFX bundle.
- `--client-p12-password` / `--client-p12-password-env-var`: the optional P12 password.
- `--client-certificate-targets`: additional explicit HTTPS URLs whose host and port
  may receive the identity. This is required for SaaS discovery, which generates URLs
  from organization names instead of accepting target URLs.

Direct and environment-variable inputs for the same value are mutually exclusive.
PEM and P12 inputs cannot be combined. Encrypted PEM keys are not supported.

```bash
webscan discover application --targets https://app.example.com \
  --client-pem-env-var WEBSCAN_CLIENT_PEM

webscan pentest application scan cve --targets https://app.example.com \
  --client-pem-env-var WEBSCAN_CLIENT_PEM

webscan discover page --target https://app.example.com --request-method HEADLESS \
  --client-pem-env-var WEBSCAN_CLIENT_PEM
```

Credentials remain in memory, including in Nuclei. Fern reports store only the input
variable names and additional certificate-target URLs. Target URLs must explicitly use
HTTPS; `discover probe` skips HTTP targets. Unlisted hosts and ports cannot receive the
identity. Add a trusted CDN URL to `--client-certificate-targets` if its requests need the
same certificate.

Standard HTTP, GraphQL, and Nuclei HTTP/raw HTTP requests support client identities.
Local headless and Browserbase modes fulfill browser HTTP requests through Webscan's
scoped TLS transport, while JavaScript and rendering remain in Chromium. For Browserbase,
target requests originate from the Webscan host, not Browserbase's network or proxy.
This bridge does not provide client-certificate authentication for WebSockets.

Nuclei's client-certificate path currently rejects proxy configurations and overriding
HTTP/2/TLS-impersonation configurations. Other local HTTP paths support HTTP CONNECT
and SOCKS proxies where their command supports proxies; HTTPS proxies are rejected
with a client identity. Nuclei retains its existing server-certificate verification
behavior; other commands use their `--verify-tls` setting independently of client auth.

## Available Commands

webscan provides the following main commands:

- **discover**: Perform various discovery scans to identify web applications, directories, routes, and static assets
- **enumerate**: Perform various enumeration scans to identify and analyze web application components, APIs, and security controls
- **pentest**: Perform various pentest scans to identify vulnerabilities and security issues
- **completion**: Generate autocompletion scripts for various shells
- **help**: Get help about any command
- **version**: Display version information

## Version Command

Run `webscan version` to get the exact version information for your binary

## Output Formats

For more information on the various output formats that are supported by webscan, see the [Output Formats](https://method-security.github.io/docs/output.html) page in our organization wide documentation.
