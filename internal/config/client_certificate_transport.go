package config

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
)

// ClientCertificateTransport gives a transport the context's identity and checks
// every destination before dialing, including requests following redirects.
func ClientCertificateTransport(ctx context.Context, transport *http.Transport) http.RoundTripper {
	credential := GetClientCertificate(ctx)
	if credential == nil {
		return transport
	}
	transport = transport.Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	}
	transport.TLSClientConfig.Certificates = []tls.Certificate{credential.TLSIdentity()}
	return &certificateTransport{Transport: transport, credential: credential}
}

type certificateTransport struct {
	*http.Transport
	credential *ClientCertificate
}

func (t *certificateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.credential.Allows(req.URL.String()) {
		return nil, fmt.Errorf("client certificate request blocked: destination is outside the explicit HTTPS targets")
	}
	return t.Transport.RoundTrip(req)
}
