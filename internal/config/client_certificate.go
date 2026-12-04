package config

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"strings"

	"software.sslmate.com/src/go-pkcs12"
)

type clientCertificateContextKey struct{}

// ClientCertificate holds an in-memory identity scoped to explicitly supplied HTTPS targets.
// Its fields are private so it cannot accidentally be serialized into a report.
type ClientCertificate struct {
	identity tls.Certificate
	origins  map[string]struct{}
}

// WithClientCertificate decodes the PKCS#12 bundle once, without writing any secret to disk.
func WithClientCertificate(ctx context.Context, encoded, password string, targets []string) (context.Context, error) {
	return withClientCertificate(ctx, encoded, password, targets, false, false)
}

// WithProbeClientCertificate scopes the identity to HTTPS targets; probe skips HTTP targets.
func WithProbeClientCertificate(ctx context.Context, encoded, password string, targets []string) (context.Context, error) {
	return withClientCertificate(ctx, encoded, password, targets, true, false)
}

// WithPEMClientCertificate loads a combined PEM identity without writing secrets to disk.
func WithPEMClientCertificate(ctx context.Context, combined string, targets []string) (context.Context, error) {
	return withClientCertificate(ctx, combined, "", targets, false, true)
}

// WithProbePEMClientCertificate allows probe to skip HTTP targets.
func WithProbePEMClientCertificate(ctx context.Context, combined string, targets []string) (context.Context, error) {
	return withClientCertificate(ctx, combined, "", targets, true, true)
}

func withClientCertificate(ctx context.Context, encoded, password string, targets []string, probe, pemInput bool) (context.Context, error) {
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
	identity, err := decodeClientIdentity(encoded, password, pemInput)
	if err != nil {
		return nil, err
	}
	credential := &ClientCertificate{identity: identity, origins: origins}
	return context.WithValue(ctx, clientCertificateContextKey{}, credential), nil
}

func decodeClientIdentity(material, password string, pemInput bool) (tls.Certificate, error) {
	if pemInput {
		identity, err := tls.X509KeyPair([]byte(material), []byte(material))
		if err != nil {
			return tls.Certificate{}, errors.New("client PEM must contain a certificate and matching unencrypted private key, with the leaf certificate before any chain certificates")
		}
		return identity, nil
	}
	bundle, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(material), ""))
	if err != nil || len(bundle) == 0 {
		return tls.Certificate{}, errors.New("--client-p12-base64 must contain a non-empty base64-encoded PKCS#12 bundle")
	}
	key, leaf, chain, err := pkcs12.DecodeChain(bundle, password)
	if err != nil {
		return tls.Certificate{}, errors.New("cannot open client PKCS#12 bundle; check its format and password")
	}
	if key == nil || leaf == nil {
		return tls.Certificate{}, errors.New("client PKCS#12 bundle must contain a private key and certificate")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, errors.New("client PKCS#12 private key is not supported")
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, cert := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	identity, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		return tls.Certificate{}, errors.New("client PKCS#12 certificate and private key do not match or are unsupported")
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
