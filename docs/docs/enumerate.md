# Enumerate

The `webscan enumerate` command performs various enumeration scans to identify and analyze web application components, APIs, and security controls.

## Usage
```bash
webscan enumerate [command]
```

## Available Commands

- **api-application**: Enumerate API applications including GraphQL and Swagger endpoints
- **cms**: Enumerate content management systems like WordPress plugins and Drupal modules
- **container-registry**: Enumerate container registries including Docker registries
- **general**: Perform general enumeration tasks like rate limit testing
- **javascript**: Analyze JavaScript bundles for endpoints, secrets, and declared chunks
- **kube**: Enumerate Kubernetes resources and configurations

## Commands

### API Application

Subcommands for enumerating API applications.

#### GraphQL
```bash
webscan enumerate api-application graphql --target https://example.com
```
##### Help Text
```bash
webscan enumerate api-application graphql -h
Discover and analyze GraphQL endpoints, including introspection queries and potential security issues.

Usage:
  webscan enumerate api-application graphql [flags]

Flags:
  -h, --help            help for graphql
      --target string   URL target to perform GraphQL enumeration against

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

#### Swagger
```bash
webscan enumerate api-application swagger --target https://example.com
```
##### Help Text
```bash
webscan enumerate api-application swagger -h
Discover and analyze Swagger/OpenAPI documentation to identify API endpoints and their specifications.

Usage:
  webscan enumerate api-application swagger [flags]

Flags:
      --headless-path string   Path to headless browser executable
  -h, --help                   help for swagger
      --target string          URL target to perform Swagger enumeration against
      --timeout int            Timeout per request in seconds (default 30)

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### Kube
```bash
webscan enumerate kube --target https://example.com
```
#### Help Text
```bash
webscan enumerate kube -h
Discover and analyze Kubernetes resources, including pods, services, and potential security misconfigurations.

Usage:
  webscan enumerate kube [flags]

Flags:
  -h, --help            help for kube
      --target string   URL target to perform Kubernetes enumeration against
      --timeout int     Timeout per request in seconds (default 30)
      --verify-tls      Verify TLS certificates when making HTTPS requests

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### JavaScript
```bash
webscan enumerate javascript --targets https://example.com
```

For applications requiring mutual TLS, you can supply one combined PEM value containing
the client certificate, optional chain certificates, and its matching **unencrypted**
private key. Place the client certificate before any chain certificates. The private
key block can appear before or after the certificates.

```bash
webscan enumerate javascript --targets https://example.com \
  --client-pem-env-var WEBSCAN_CLIENT_PEM
```

`WEBSCAN_CLIENT_PEM` must contain the actual multiline PEM text, not a file path or an
extra base64 encoding. Alternatively, pass that text directly with `--client-pem`.
These two flags are mutually exclusive and cannot be combined with P12 bundle or
password flags. Encrypted PEM private keys are not supported. The report records only
`clientPemEnvVar` when the environment-variable flag is used. All discovery, enumeration, and pentest commands inherit these same PEM flags; see
[client certificates](./index.md#client-certificates-mutual-tls) for backend details.

Alternatively, supply a base64-encoded PKCS#12 (`.p12`/`.pfx`)
bundle containing the client certificate and private key. For example, with the bundle
and its password already in environment variables:

```bash
webscan enumerate javascript --targets https://example.com \
  --client-p12-base64-env-var WEBSCAN_P12_BASE64 \
  --client-p12-password-env-var WEBSCAN_P12_PASSWORD
```

Omit the password flag for an empty-password bundle. Direct values can instead be passed
with `--client-p12-base64` and `--client-p12-password`; each direct flag is mutually
exclusive with its corresponding environment-variable flag.

The credential is decoded in memory and used for pages, bundles, chunks, and optional
source maps. With a credential active, all targets must explicitly use HTTPS. Requests
and redirects are restricted to the host-and-port combinations in `--targets`, including
discovered scripts: an unlisted CDN origin is blocked. Add a trusted CDN URL to
`--client-certificate-targets` only if it should also receive this identity. Reports record only the variable
names in `clientP12Base64EnvVar` and `clientP12PasswordEnvVar`, never the bundle or password.
`--verify-tls` independently controls server-certificate verification. HTTPS proxies
are unsupported with client certificates; HTTP CONNECT and SOCKS proxies are supported.

#### Help Text
```bash
webscan enumerate javascript -h
Analyze the JavaScript an application serves, extracting API endpoints, configuration and
secrets. Targets may be pages or bundles: a page contributes the scripts it declares, a bundle is
analyzed directly. Lazily-loaded chunks are resolved from a bundle's own chunk manifest rather than
from the DOM, which never references them.

Usage:
  webscan enumerate javascript [flags]

Flags:
      --analysis-window-bytes int           Bytes of source analyzed per parse (default 262144)
      --analysis-window-overlap-bytes int   Bytes each analysis window overlaps the previous one (default 65536)
      --client-pem string                    Combined PEM text containing the client certificate, optional chain, and matching unencrypted private key; scoped to explicit HTTPS targets
      --client-pem-env-var string            Name of the environment variable containing the combined client PEM text
      --client-p12-base64 string             Base64-encoded PKCS#12 (.p12/.pfx) bundle containing the client certificate and private key; scoped to explicit HTTPS targets
      --client-p12-base64-env-var string     Name of the environment variable containing the base64-encoded PKCS#12 (.p12/.pfx) bundle containing the client certificate and private key
      --client-p12-password string           Password for the PKCS#12 client identity (optional; sensitive)
      --client-p12-password-env-var string   Name of the environment variable containing the PKCS#12 password (optional)
      --cookie stringArray                  Cookie as 'name=value' (repeatable)
      --fetch-source-maps                   Fetch the source map published beside each artifact, when one is
      --follow-chunks                       Resolve and analyze the lazily-loaded chunks the bundle's runtime declares (default true)
      --header stringArray                  Request header as 'Name: Value' (repeatable)
  -h, --help                                help for javascript
      --ignore-cross-domain-endpoints       Ignore API bases whose host is not the target host or a subdomain of it (default true)
      --jitter int                          Jitter percentage (0-100) to apply random variance to sleep delay
      --max-artifacts int                   Maximum number of artifacts to retrieve across the run, targets included (0 = unlimited) (default 50)
      --max-redirects int                   Maximum number of redirects to follow (default 3)
      --sleep int                           Number of seconds to sleep between requests
      --targets strings                     Page or JavaScript bundle URLs to analyze as one application
      --threads int                         Number of concurrent chunk fetches
      --timeout int                         Timeout per request in seconds (default 60)
      --user-agent string                   User-Agent preset (RANDOM, CHROME, FIREFOX, SAFARI, EDGE) (default "RANDOM")
      --verify-tls                          Verify TLS certificates when making HTTPS requests
```

### CMS

Enumerate content management systems.

#### WordPress Plugins

In addition to enumerating installed plugins, this command detects the WordPress core version running on the target, trying (in order of reliability) the HTML `<meta name="generator">` tag and `?ver=` query strings on known core-authored `wp-includes`/`wp-admin` asset URLs. The detected version and the method that found it are reported as `version` and `versionSource` on each target.

```bash
webscan enumerate cms wordpress plugins --targets https://example.com
```
##### Help Text
```bash
webscan enumerate cms wordpress plugins -h
Discover and analyze WordPress plugins to identify installed components and potential security issues.

Usage:
  webscan enumerate cms wordpress plugins [flags]

Flags:
  -h, --help                         help for plugins
      --jitter int                   Jitter percentage (0-100) to apply random variance to sleep delay
      --plugins strings              Specific WordPress plugins to check for
      --plugins-file-paths strings   Paths to files containing WordPress plugin lists
      --plugins-file-size string     Size of the WordPress plugin list to use (default "SMALL")
      --sleep int                    Number of seconds to sleep between requests
      --targets strings              URL targets to perform WordPress plugin enumeration against
      --threads int                  Number of concurrent threads for scanning (default 50)
      --timeout int                  Timeout per request in seconds (default 30)
      --user-agent string            User-Agent preset (RANDOM, CHROME, FIREFOX, SAFARI, EDGE) (default "RANDOM")
      --verify-tls                   Verify TLS certificates when making HTTPS requests

Global Flags:
      --http-proxy string    HTTP/HTTPS proxy URL (e.g., http://proxy.example.com:8080)
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
      --socks-proxy string   SOCKS proxy URL (e.g., socks5://proxy.example.com:1080)
  -v, --verbose              Verbose output
```

#### Drupal Modules
```bash
webscan enumerate cms drupal modules --targets https://example.com
```
##### Help Text
```bash
webscan enumerate cms drupal modules -h
Discover and analyze Drupal modules to identify installed components and potential security issues.

Usage:
  webscan enumerate cms drupal modules [flags]

Flags:
  -h, --help                         help for modules
      --modules strings              Specific Drupal modules to check for
      --modules-file-paths strings   Paths to files containing Drupal module lists
      --modules-file-size string     Size of the Drupal module list to use (default "SMALL")
      --targets strings              URL targets to perform Drupal module enumeration against
      --threads int                  Number of concurrent threads for scanning (default 50)
      --timeout int                  Timeout per request in seconds (default 30)
      --verify-tls                   Verify TLS certificates when making HTTPS requests

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```


### Container Registry

Enumerate container registries and their contents.

#### Docker
```bash
webscan enumerate container-registry docker --targets https://registry.example.com
```
##### Help Text
```bash
webscan enumerate container-registry docker -h
Discover and analyze Docker container registries, including repositories, images, and their manifest data.

Usage:
  webscan enumerate container-registry docker [flags]

Flags:
  -h, --help              help for docker
      --targets strings   URLs of Docker Container Registries to enumerate
      --threads int       Number of concurrent manifest requests per repository (default 50)
      --timeout int       Timeout per request in seconds (default 30)
      --verify-tls        Verify TLS certificates when making HTTPS requests

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```

### General

Perform general enumeration tasks.

#### Ratelimit
```bash
webscan enumerate general ratelimit --targets https://example.com
```
##### Help Text
```bash
webscan enumerate general ratelimit -h
Analyze and test rate limiting controls to identify potential bypasses or misconfigurations.

Usage:
  webscan enumerate general ratelimit [flags]

Flags:
  -h, --help                help for ratelimit
      --max-requests int    Maximum number of requests to send (default 100)
      --sleep int           Time window between requests in seconds
      --targets strings     URL targets to perform rate limit enumeration against
      --threads int         Number of concurrent threads for scanning (default 100)
      --timeout int         Timeout per request in seconds (default 5)
      --verify-tls          Verify TLS certificates when making HTTPS requests

Global Flags:
  -o, --output string        Output format (signal, json, yaml). Default value is signal (default "signal")
  -f, --output-file string   Path to output file. If blank, will output to STDOUT
  -q, --quiet                Suppress output
  -v, --verbose              Verbose output
```
