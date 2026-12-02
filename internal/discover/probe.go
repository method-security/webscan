package general

import (
	// Standard
	"context"
	"fmt"
	"strings"
	"time"

	internalconfig "github.com/Method-Security/webscan/internal/config"

	// Generated
	common "github.com/Method-Security/webscan/generated/go/common"
	"github.com/Method-Security/webscan/generated/go/discover"

	// Internal
	internalcommon "github.com/Method-Security/webscan/internal/common"
	// Utils
	utils "github.com/Method-Security/webscan/utils"
	requesthelpers "github.com/Method-Security/webscan/utils/request/helpers"
	retry "github.com/Method-Security/webscan/utils/request/retry"
)

func createSendHTTPRequestConfig(ctx context.Context, baseURL, path string, queryParams map[string]string, config *discover.DiscoverProbeConfig, browserbaseSecrets *common.BrowserbaseRequestSecrets) common.SendHttpRequestConfig {
	request := common.HttpRequest{
		BaseUrl: baseURL,
		Path:    path,
		Method:  common.HttpMethodGet,
		Params: &common.HttpRequestParams{
			Query: queryParams,
		},
	}

	sendConfig := common.SendHttpRequestConfig{
		Request:                    &request,
		MaxRedirects:               config.MaxRedirects,
		VerifyTls:                  config.VerifyTls,
		Timeout:                    config.Timeout,
		IgnoreCrossDomainRedirects: config.IgnoreCrossDomainRedirects,
		UserAgent:                  config.UserAgent,
		RequestMethod:              config.RequestMethod,
		HeadlessConfig:             config.HeadlessConfig,
		BrowserbaseConfig:          config.BrowserbaseConfig,
		BrowserbaseSecrets:         browserbaseSecrets,
	}

	// Add proxy settings from context
	requesthelpers.ApplyProxySettings(ctx, &sendConfig)

	return sendConfig
}

// sendRequestWithProtocol attempts to connect to a target using the specified protocol
func sendRequestWithProtocol(ctx context.Context, target string, protocol string, config *discover.DiscoverProbeConfig, browserbaseSecrets *common.BrowserbaseRequestSecrets) (*common.HttpRequestResponse, error) {
	sanitizedTarget := requesthelpers.RemoveScheme(target)
	fullURL := protocol + "://" + sanitizedTarget

	baseURL, path, queryParams, err := requesthelpers.SplitTargetURL(fullURL)
	if err != nil {
		return nil, fmt.Errorf("invalid address %s: %v", fullURL, err)
	}

	requestConfig := createSendHTTPRequestConfig(ctx, baseURL, path, queryParams, config, browserbaseSecrets)
	httpRequestResponse, _, err := retry.SendRequest(ctx, requestConfig, nil, config.Retries)
	if err != nil {
		return nil, fmt.Errorf("failed to probe %s - %s", fullURL, err)
	}

	return httpRequestResponse, nil
}

// sendRequests attempts to connect to a target using the specified protocol(s)
// If a specific protocol is set in config, only that protocol is used
// Otherwise, attempts both HTTPS and HTTP protocols for backward compatibility
func sendRequests(ctx context.Context, target string, config *discover.DiscoverProbeConfig, browserbaseSecrets *common.BrowserbaseRequestSecrets) ([]*common.HttpRequestResponse, []string) {
	if internalconfig.GetClientCertificate(ctx) != nil {
		if strings.HasPrefix(strings.ToLower(target), "http://") {
			return nil, nil
		}
		if config.Protocol != nil && *config.Protocol == common.WebProtocolHttp {
			return nil, []string{"client certificate authentication requires HTTPS probing"}
		}
		response, err := sendRequestWithProtocol(ctx, target, "https", config, browserbaseSecrets)
		if err != nil {
			return nil, []string{err.Error()}
		}
		return []*common.HttpRequestResponse{response}, nil
	}
	httpRequestResponses := []*common.HttpRequestResponse{}
	var httpErr, httpsErr error

	// Check if a specific protocol is configured
	if config.Protocol != nil {
		switch *config.Protocol {
		case common.WebProtocolHttp:
			// Only try HTTP
			if httpResponse, err := sendRequestWithProtocol(ctx, target, "http", config, browserbaseSecrets); err != nil {
				httpErr = err
			} else {
				httpRequestResponses = append(httpRequestResponses, httpResponse)
			}
		case common.WebProtocolHttps:
			// Only try HTTPS
			if httpsResponse, err := sendRequestWithProtocol(ctx, target, "https", config, browserbaseSecrets); err != nil {
				httpsErr = err
			} else {
				httpRequestResponses = append(httpRequestResponses, httpsResponse)
			}
		}
	} else {
		// No specific protocol set - maintain existing behavior (try both)
		// Try HTTP request
		if httpResponse, err := sendRequestWithProtocol(ctx, target, "http", config, browserbaseSecrets); err != nil {
			httpErr = err
		} else {
			httpRequestResponses = append(httpRequestResponses, httpResponse)
		}

		// Try HTTPS request
		if httpsResponse, err := sendRequestWithProtocol(ctx, target, "https", config, browserbaseSecrets); err != nil {
			httpsErr = err
		} else {
			httpRequestResponses = append(httpRequestResponses, httpsResponse)
		}
	}

	// Return errors based on what was attempted
	var errors []string
	if config.Protocol != nil {
		// If specific protocol was set, only return its error if it failed
		if *config.Protocol == common.WebProtocolHttp && httpErr != nil {
			errors = append(errors, httpErr.Error())
		} else if *config.Protocol == common.WebProtocolHttps && httpsErr != nil {
			errors = append(errors, httpsErr.Error())
		}
	} else {
		// If no specific protocol was set, only return errors if both requests failed
		if httpErr != nil && httpsErr != nil {
			errors = append(errors, httpErr.Error(), httpsErr.Error())
		}
	}

	return httpRequestResponses, errors
}

// PerformWebProbe performs web probing for the given config and returns a DiscoverProbeReport.
func PerformWebProbe(ctx context.Context, config *discover.DiscoverProbeConfig, browserbaseSecrets *common.BrowserbaseRequestSecrets) (*discover.DiscoverProbeReport, error) {
	// Initialize report
	result := discover.DiscoverProbeResult{}
	report := &discover.DiscoverProbeReport{Config: config, Result: &result}
	errors := []string{}

	// Single loop to process all targets
	targets := []*discover.DiscoverProbeTargetInfo{}
	for i, target := range config.Targets {
		responses, errs := sendRequests(ctx, target, config, browserbaseSecrets)
		if len(errs) > 0 {
			errors = append(errors, errs...)
		}
		if len(responses) > 0 {
			targetInfo := &discover.DiscoverProbeTargetInfo{
				Target:   target,
				Attempts: responses,
			}
			targetInfo.WafDetection = internalcommon.DetectWafFromResponses(responses)
			targets = append(targets, targetInfo)
		}

		if config.Sleep > 0 && i < len(config.Targets)-1 {
			delay := utils.CalculateDelayWithJitter(config.Sleep, config.Jitter)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				result.Targets = targets
				report.Errors = errors
				return report, nil
			}
		}
	}

	result.Targets = targets
	report.Errors = errors
	return report, nil
}
