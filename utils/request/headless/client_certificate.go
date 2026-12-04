package headless

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	common "github.com/Method-Security/webscan/generated/go/common"
	appconfig "github.com/Method-Security/webscan/internal/config"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"golang.org/x/net/proxy"
)

// installClientCertificateBridge fulfills browser HTTP requests through a scoped
// Go TLS transport. This works for both local Chrome and Browserbase: keys stay
// in the Webscan process, while JavaScript and rendering still run in Chrome.
func installClientCertificateBridge(ctx context.Context, page *rod.Page, config common.SendHttpRequestConfig, onError func(error)) (func(), error) {
	if appconfig.GetClientCertificate(ctx) == nil {
		return func() {}, nil
	}
	transport := &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: !config.VerifyTls, //nolint:gosec // caller-controlled server verification
		},
	}
	if config.HttpProxy != nil && *config.HttpProxy != "" {
		proxyURL, err := url.Parse(*config.HttpProxy)
		if err != nil || proxyURL.Scheme != "http" {
			return nil, fmt.Errorf("client certificate browser requests require an HTTP CONNECT or SOCKS proxy")
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	} else if config.SocksProxy != nil && *config.SocksProxy != "" {
		proxyURL, err := url.Parse(*config.SocksProxy)
		if err != nil {
			return nil, fmt.Errorf("invalid SOCKS proxy URL")
		}
		dialer, err := proxy.FromURL(proxyURL, &net.Dialer{Timeout: time.Duration(config.Timeout) * time.Second})
		if err != nil {
			return nil, fmt.Errorf("invalid SOCKS proxy configuration")
		}
		contextDialer, ok := dialer.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("SOCKS proxy does not support context dialing")
		}
		transport.DialContext = contextDialer.DialContext
	}
	client := &http.Client{
		Transport: appconfig.ClientCertificateTransport(ctx, transport),
		Timeout:   time.Duration(config.Timeout) * time.Second,
		// Chrome follows redirects so every hop goes through interception.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	router := page.HijackRequests()
	err := router.Add("*", "", func(h *rod.Hijack) {
		h.Request.SetContext(page.GetContext())
		if err := h.LoadResponse(client, true); err != nil {
			h.Response.Fail(proto.NetworkErrorReasonBlockedByClient)
			onError(fmt.Errorf("client certificate browser request failed: %w", err))
		}
	})
	if err != nil {
		_ = router.Stop()
		client.CloseIdleConnections()
		return nil, err
	}
	go router.Run()
	return func() {
		_ = router.Stop()
		client.CloseIdleConnections()
	}, nil
}
