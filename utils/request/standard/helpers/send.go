package standard

import (
	// Standard
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"time"

	// Method
	"github.com/Method-Security/pkg/httpclient"
	// Generated
	common "github.com/Method-Security/webscan/generated/go/common"
	appconfig "github.com/Method-Security/webscan/internal/config"

	// Utils
	utils "github.com/Method-Security/webscan/utils"
	requesthelpers "github.com/Method-Security/webscan/utils/request/helpers"
	useragent "github.com/Method-Security/webscan/utils/useragent"

	// External
	svc1log "github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

type reusableClientContextKey struct{}

// WithReusableClient stores a standard HTTP client on the context so callers that issue many
// requests with the same transport settings can reuse connections instead of creating a new
// transport for every request.
func WithReusableClient(ctx context.Context, config common.SendHttpRequestConfig) context.Context {
	return context.WithValue(ctx, reusableClientContextKey{}, newHTTPClient(ctx, config))
}

func SendHTTPRequest(ctx context.Context, url string, headers map[string]string, bodyReader io.Reader, config common.SendHttpRequestConfig) (*http.Response, []string, error) {
	log := svc1log.FromContext(ctx)
	log.Debug("Sending request", svc1log.SafeParam("url", url), svc1log.SafeParam("maxRedirects", config.MaxRedirects))
	if appconfig.GetClientCertificate(ctx) != nil && config.HttpProxy != nil {
		proxyURL, err := neturl.Parse(*config.HttpProxy)
		if err == nil && proxyURL.Scheme == "https" {
			// Go also uses TLSClientConfig for the proxy handshake. Do not present the
			// target identity to an HTTPS proxy that requests a client certificate.
			return nil, nil, fmt.Errorf("client certificate authentication does not support HTTPS proxies; use an HTTP CONNECT or SOCKS proxy")
		}
	}

	client := clientFromContext(ctx)
	if client == nil {
		client = newHTTPClient(ctx, config)
	}

	// Initialize Redirect Chain
	redirectChain := []string{url}

	// Buffer the body if it exists
	var bodyBuffer *bytes.Buffer
	if bodyReader != nil {
		bodyBuffer = &bytes.Buffer{}
		if _, err := io.Copy(bodyBuffer, bodyReader); err != nil {
			log.Error("Failed to buffer request body", svc1log.SafeParam("error", err.Error()))
			return nil, redirectChain, fmt.Errorf("failed to buffer request body: %v", err)
		}
	}

	resolvedUserAgent := useragent.Resolve(config.UserAgent)

	// Handle Redirects (Runs once if MaxRedirects == 0 which is for requests that don't follow redirects)
	currentURL := url

	// finalizeResponse enforces the standardized cross-domain policy on the FINAL
	// landed URL only. Intermediate hops may traverse any host (e.g.
	// example.com -> 127.0.0.1 -> www.example.com); only the host we ultimately land
	// on must be the original request host or a subdomain of it (utils.IsHostInScope).
	// This mirrors the headless transport, which compares the first and last entries of
	// the redirect chain rather than every hop.
	finalizeResponse := func(resp *http.Response) (*http.Response, []string, error) {
		if !utils.HostAllowed(utils.ScopeOf(config.ScopeDomains, config.ScopeCidrs), url, currentURL) {
			log.Info("Blocking out-of-scope redirect", svc1log.SafeParam("from", url), svc1log.SafeParam("to", currentURL))
			if resp != nil {
				if closeErr := resp.Body.Close(); closeErr != nil {
					log.Error("Failed to close response body", svc1log.SafeParam("error", closeErr.Error()))
				}
			}
			return nil, redirectChain, fmt.Errorf("cross-domain redirect blocked: %s -> %s", url, currentURL) // Dont change this comment used for DD metric
		}
		return resp, redirectChain, nil
	}

	closeResponseBody := func(resp *http.Response) {
		if resp == nil || resp.Body == nil {
			return
		}
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error("Failed to close response body", svc1log.SafeParam("error", closeErr.Error()))
		}
	}

	for redirects := 0; redirects <= config.MaxRedirects; redirects++ {
		if credential := appconfig.GetClientCertificate(ctx); credential != nil && !credential.Allows(currentURL) {
			return nil, redirectChain, fmt.Errorf("client certificate request blocked: destination is outside the explicit HTTPS targets")
		}
		var reqBody io.Reader
		if bodyBuffer != nil {
			reqBody = bytes.NewReader(bodyBuffer.Bytes())
		}

		requestHeaders := headersWithUserAgent(headers, resolvedUserAgent)

		// Send Request
		clientResp, err := client.Request(ctx, string(config.Request.Method), currentURL, reqBody, requestHeaders)
		if err != nil {
			detail := requesthelpers.ClassifyTransportError(err)
			log.Error("Failed to send request",
				svc1log.SafeParam("url", currentURL),
				svc1log.SafeParam("category", string(detail.Category)),
				svc1log.SafeParam("error", detail.Cause))
			return nil, redirectChain, fmt.Errorf("request to %s failed [%s]: %s", currentURL, detail.Category, detail.Cause)
		}
		resp := httpResponseFromClientResponse(clientResp)

		// Check if Response is not a redirect, return
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			// Trailing-slash redirects update currentURL without adding a new
			// redirectChain entry (they are not counted as real redirects).
			// Update the last chain entry in-place so the chain length stays
			// accurate and callers get the true canonical URL without a
			// spurious extra hop.
			if currentURL != redirectChain[len(redirectChain)-1] {
				redirectChain[len(redirectChain)-1] = currentURL
			}
			return finalizeResponse(resp)
		}

		// Get Location Header (Case Insensitive)
		location := resp.Header.Get("Location")
		if location == "" {
			log.Debug("No location header found returning response", svc1log.SafeParam("url", currentURL), svc1log.SafeParam("status", resp.StatusCode))
			if currentURL != redirectChain[len(redirectChain)-1] {
				redirectChain[len(redirectChain)-1] = currentURL
			}
			return finalizeResponse(resp)
		}

		// Parse Redirect Location first — we need the resolved URL to decide
		// whether this is a trailing-slash hop before applying the budget check.
		parsedCurrentURL, err := neturl.Parse(currentURL)
		if err != nil {
			log.Error("Failed to parse current URL", svc1log.SafeParam("url", currentURL), svc1log.SafeParam("error", err.Error()))
			closeResponseBody(resp)
			return nil, redirectChain, fmt.Errorf("failed to parse current URL: %v", err)
		}
		nextURL, err := parsedCurrentURL.Parse(location)
		if err != nil {
			log.Error("Failed to parse redirect location", svc1log.SafeParam("error", err.Error()))
			closeResponseBody(resp)
			return nil, redirectChain, fmt.Errorf("failed to parse redirect location: %v", err)
		}

		// Check if this is just a trailing slash redirect (should not count as a
		// redirect and must be checked BEFORE the budget gate so that
		// MaxRedirects=0 callers still get transparent slash-normalisation).
		if utils.IsTrailingSlashRedirect(currentURL, nextURL.String()) {
			log.Debug("Detected trailing slash redirect, not counting as redirect", svc1log.SafeParam("from", currentURL), svc1log.SafeParam("to", nextURL.String()))
			// Close Response Body
			err = resp.Body.Close()
			if err != nil {
				log.Error("Failed to close response body", svc1log.SafeParam("error", err.Error()))
				return nil, redirectChain, fmt.Errorf("failed to close response body: %v", err)
			}
			// Update current URL but don't increment redirect count
			currentURL = nextURL.String()
			redirects-- // Decrement to offset the loop increment
			continue
		}

		// Budget check — only for non-trailing-slash redirects. The cross-domain
		// policy is intentionally NOT applied per hop; intermediate hosts may be
		// traversed and only the final landed URL is validated via finalizeResponse.
		// With MaxRedirects=0 the caller opts into "give me the redirect response
		// as-is so I can read Location/Set-Cookie" (e.g. wp-login.php success
		// detection where the 302 to /wp-admin/ IS the success signal).  Without
		// this, a 3xx-with-Location on a MaxRedirects=0 call would surface as
		// "maximum redirects exceeded" and the response would be inaccessible.
		if redirects >= config.MaxRedirects {
			log.Debug("Redirect budget exhausted; returning redirect response as-is",
				svc1log.SafeParam("url", currentURL),
				svc1log.SafeParam("status", resp.StatusCode),
				svc1log.SafeParam("location", location),
				svc1log.SafeParam("maxRedirects", config.MaxRedirects))
			if currentURL != redirectChain[len(redirectChain)-1] {
				redirectChain[len(redirectChain)-1] = currentURL
			}
			return finalizeResponse(resp)
		}

		// Close Response Body
		err = resp.Body.Close()
		if err != nil {
			log.Error("Failed to close response body", svc1log.SafeParam("error", err.Error()))
			return nil, redirectChain, fmt.Errorf("failed to close response body: %v", err)
		}

		// Update Redirect Chain + Current URL
		log.Debug("Following redirect", svc1log.SafeParam("from", currentURL), svc1log.SafeParam("to", nextURL.String()))
		redirectChain = append(redirectChain, nextURL.String())
		currentURL = nextURL.String()
	}

	return nil, redirectChain, fmt.Errorf("maximum redirects (%d) exceeded for %s", config.MaxRedirects, url)
}

func clientFromContext(ctx context.Context) *httpclient.Client {
	client, _ := ctx.Value(reusableClientContextKey{}).(*httpclient.Client)
	return client
}

func newHTTPClient(ctx context.Context, config common.SendHttpRequestConfig) *httpclient.Client {
	options := []httpclient.Option{
		httpclient.WithTimeout(time.Duration(config.Timeout) * time.Second),
		httpclient.WithTLSVerify(config.VerifyTls),
		httpclient.WithMaxRedirects(0),
	}
	if credential := appconfig.GetClientCertificate(ctx); credential != nil {
		options = append(options, httpclient.WithTransport(&http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: !config.VerifyTls, //nolint:gosec // configurable by caller
				Certificates:       []tls.Certificate{credential.TLSIdentity()},
			},
		}))
	}

	if config.HttpProxy != nil && *config.HttpProxy != "" {
		options = append(options, httpclient.WithHTTPProxy(*config.HttpProxy))
	} else if config.SocksProxy != nil && *config.SocksProxy != "" {
		options = append(options, httpclient.WithSOCKSProxy(*config.SocksProxy))
	}
	return httpclient.New(options...)
}

func httpResponseFromClientResponse(resp *httpclient.Response) *http.Response {
	return &http.Response{
		StatusCode:    resp.StatusCode,
		Status:        fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)),
		Header:        resp.Headers,
		Body:          io.NopCloser(bytes.NewReader(resp.Body)),
		ContentLength: int64(len(resp.Body)),
	}
}

func headersWithUserAgent(headers map[string]string, userAgent string) map[string]string {
	result := make(map[string]string, len(headers)+1)
	hasUserAgent := false
	for key, value := range headers {
		result[key] = value
		if http.CanonicalHeaderKey(key) == "User-Agent" {
			hasUserAgent = true
		}
	}
	if !hasUserAgent {
		result["User-Agent"] = userAgent
	}
	return result
}
