package nuclei

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	appconfig "github.com/Method-Security/webscan/internal/config"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	nucleilib "github.com/projectdiscovery/nuclei/v3/lib"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
)

// configureClientCertificate installs the identity on this engine's dialer, not
// process-wide TLS defaults. HTTP, raw HTTP, and Nuclei's headless HTTP bridge
// use this dialer. No PEM key files are needed.
func configureClientCertificate(ctx context.Context, eng *nucleilib.NucleiEngine) (func(), error) {
	credential := appconfig.GetClientCertificate(ctx)
	if credential == nil {
		return func() {}, nil
	}
	options := eng.Options()
	if options.AliveHttpProxy != "" || options.AliveSocksProxy != "" {
		return nil, fmt.Errorf("Nuclei client certificates cannot be combined with a proxy")
	}
	if options.ForceAttemptHTTP2 || options.TlsImpersonate || options.HasClientCertificates() {
		return nil, fmt.Errorf("Nuclei client certificate context cannot be combined with an overriding TLS configuration")
	}
	dialers := protocolstate.GetDialersWithId(options.ExecutionId)
	if dialers == nil {
		return nil, fmt.Errorf("Nuclei dialers not initialized")
	}
	dialOptions := fastdialer.DefaultOptions
	dialOptions.DialerTimeout = time.Duration(options.Timeout) * time.Second
	dialOptions.WithDialerHistory = true
	dialOptions.DisableZtlsFallback = true
	dialOptions.NetworkPolicy = dialers.NetworkPolicy
	dialOptions.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Nuclei's scanner does not verify server certificates by default.
		InsecureSkipVerify: true, //nolint:gosec
		Certificates:       []tls.Certificate{credential.TLSIdentity()},
	}
	dialOptions.OnValidateTarget = func(hostname, _ string, port string) error {
		if !credential.Allows("https://" + net.JoinHostPort(hostname, port)) {
			return fmt.Errorf("client certificate request blocked: destination is outside the explicit HTTPS targets")
		}
		return nil
	}
	dialer, err := fastdialer.NewDialer(dialOptions)
	if err != nil {
		return nil, err
	}
	previous := dialers.Fastdialer
	dialers.Fastdialer = dialer
	// Engine.Close owns the replacement. Keep the previous dialer alive until
	// the engine closes because initialized clients may still reference it.
	return previous.Close, nil
}
