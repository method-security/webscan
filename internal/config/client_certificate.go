package config

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strings"
)

type clientCertificateContextKey struct{}

// ClientCertificate holds an in-memory identity scoped to explicitly supplied HTTPS targets.
// Its fields are private so it cannot accidentally be serialized into a report.
type ClientCertificate struct {
	identity tls.Certificate
	origins  map[string]struct{}
}

// WithPEMClientCertificate loads a combined PEM identity without writing secrets to disk.
func WithPEMClientCertificate(ctx context.Context, combined string, targets []string) (context.Context, error) {
	return withClientCertificate(ctx, combined, targets, false)
}

// WithProbePEMClientCertificate allows probe to skip HTTP targets.
func WithProbePEMClientCertificate(ctx context.Context, combined string, targets []string) (context.Context, error) {
	return withClientCertificate(ctx, combined, targets, true)
}

func withClientCertificate(ctx context.Context, combined string, targets []string, probe bool) (context.Context, error) {
	origins := make(map[string]struct{})
	for _, target := range targets {
		if probe && strings.HasPrefix(strings.ToLower(target), "http://") {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(target), "https://") {
			return nil, errors.New("client certificate authentication requires an explicit https:// target; HTTP and scheme-less targets are not supported")
		}
		origin, err := httpsOrigin(target)
		if err != nil {
			return nil, err
		}
		origins[origin] = struct{}{}
	}
	if len(origins) == 0 {
		return nil, errors.New("client certificate authentication requires an explicit https:// target")
	}
	identity, err := decodeClientIdentity(combined)
	if err != nil {
		return nil, err
	}
	credential := &ClientCertificate{identity: identity, origins: origins}
	return context.WithValue(ctx, clientCertificateContextKey{}, credential), nil
}

func decodeClientIdentity(material string) (tls.Certificate, error) {
	identity, err := tls.X509KeyPair([]byte(material), []byte(material))
	if err != nil {
		return tls.Certificate{}, errors.New("client PEM must contain a certificate and matching unencrypted private key, with the leaf certificate before any chain certificates")
	}
	return identity, nil
}

// GetClientCertificate retrieves the identity without putting secrets in generated config types.
func GetClientCertificate(ctx context.Context) *ClientCertificate {
	credential, _ := ctx.Value(clientCertificateContextKey{}).(*ClientCertificate)
	return credential
}

// TLSIdentity returns the parsed identity for configuring an HTTP transport.
func (c *ClientCertificate) TLSIdentity() tls.Certificate {
	return c.identity
}

// Allows prevents redirects and crawled links from sending the identity to another origin.
func (c *ClientCertificate) Allows(rawURL string) bool {
	origin, err := httpsOrigin(rawURL)
	if err != nil {
		return false
	}
	_, allowed := c.origins[origin]
	return allowed
}

func httpsOrigin(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return "", errors.New("client certificate authentication requires HTTPS targets without URL user information")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}
