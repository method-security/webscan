package cmd

import (
	"encoding/json"
	"errors"
	"os"

	fern "github.com/Method-Security/webscan/generated/go/pentest"
	"github.com/Method-Security/webscan/internal/pentest/credential"
	"github.com/spf13/cobra"
)

type credentialField struct {
	flag, key, description string
}

func (a *WebScan) credentialCommand() *cobra.Command {
	root := &cobra.Command{Use: "credential", Short: "Check a discovered provider credential"}
	accessID := credentialField{"access-key-id", "accessKeyId", "Access key ID"}
	token := credentialField{"access-token", "accessToken", "User access token"}
	apiKey := credentialField{"api-key", "apiKey", "Provider API key"}
	root.AddCommand(

		a.providerCredentialCommand("slack", token),
		a.providerCredentialCommand("openai", apiKey),
		a.providerCredentialCommand("gemini", apiKey),
		a.providerCredentialCommand("anthropic", apiKey),
		a.providerCredentialCommand("openrouter", apiKey),
		a.providerCredentialCommand("huggingface", token),
		a.providerCredentialCommand("replicate", credentialField{"api-token", "apiToken", "Replicate API token"}),
		a.providerCredentialCommand("litellm", apiKey, credentialField{"proxy-url", "proxyUrl", "Trusted issuing HTTPS LiteLLM proxy base URL"}),

		a.providerCredentialCommand("datadog", apiKey, credentialField{"site", "site", "Issuing Datadog site domain"}),
		a.providerCredentialCommand("npm", token, credentialField{"registry-url", "registryUrl", "Trusted issuing HTTPS npm registry"}),
		a.providerCredentialCommand("vault", credentialField{"vault-token", "vaultToken", "Vault token (lookup can consume a use)"}, credentialField{"vault-url", "vaultUrl", "Trusted issuing HTTPS Vault address"}, credentialField{"namespace", "namespace", "Optional Vault namespace"}),
		a.providerCredentialCommand("jira", credentialField{"api-token", "apiToken", "Classic Jira Cloud API token"}, credentialField{"site-url", "siteUrl", "Issuing atlassian.net site URL"}, credentialField{"email", "email", "Atlassian account email"}),
		a.providerCredentialCommand("sendgrid", apiKey, credentialField{"region", "region", "Issuing SendGrid region (us or eu)"}),
		a.providerCredentialCommand("salesforce", token, credentialField{"instance-url", "instanceUrl", "Issuing Salesforce HTTPS origin"}),
		a.providerCredentialCommand("dataverse", token, credentialField{"environment-url", "environmentUrl", "Dataverse environment HTTPS origin"}),
		a.providerCredentialCommand("hubspot", token),
		a.providerCredentialCommand("aws", accessID, credentialField{"secret-access-key", "secretAccessKey", "Secret access key"}, credentialField{"session-token", "sessionToken", "Temporary session token"}),
		a.providerCredentialCommand("azure", credentialField{"tenant-id", "tenantId", "Tenant GUID"}, credentialField{"client-id", "clientId", "Application GUID"}, credentialField{"client-secret", "clientSecret", "Service principal secret"}),
		a.providerCredentialCommand("gcp", token, credentialField{"client-email", "client_email", "Service account email"}, credentialField{"private-key", "private_key", "Service account private key in PEM format"}, credentialField{"private-key-id", "private_key_id", "Optional service account key ID"}),
		a.providerCredentialCommand("github", token),
		a.providerCredentialCommand("gitlab", token),
		a.providerCredentialCommand("cloudflare", credentialField{"api-token", "apiToken", "User API token"}),
		a.providerCredentialCommand("alibaba", accessID, credentialField{"access-key-secret", "accessKeySecret", "AccessKey secret"}, credentialField{"security-token", "securityToken", "Temporary security token"}),
	)
	return root
}

func (a *WebScan) providerCredentialCommand(provider string, fields ...credentialField) *cobra.Command {
	var reference, origin string
	cmd := &cobra.Command{Use: provider, Short: "Verify one " + provider + " credential", Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			defer a.OutputSignal.PanicHandler(cmd.Context())
			cfg := &fern.CredentialCheckConfig{Provider: provider}
			if reference != "" {
				cfg.Source = &reference
			}
			if origin != "" {
				cfg.GitlabOrigin = &origin
			}
			raw, err := credentialInput(cmd, provider, fields)
			if err != nil {
				a.OutputSignal.AddError(err)
				return
			}
			report, err := credential.Check(cmd.Context(), cfg, raw)
			if err != nil {
				a.OutputSignal.AddError(err)
				return
			}
			a.OutputSignal.Content = report
		}}
	for _, f := range fields {
		cmd.Flags().String(f.flag, "", f.description)
	}
	cmd.Flags().StringVar(&reference, "candidate-reference", "", "Method Secret Store reference for this check")
	if provider == "gitlab" {
		cmd.Flags().StringVar(&origin, "gitlab-origin", "", "Trusted HTTPS GitLab instance URL")
	}
	return cmd
}

func credentialInput(cmd *cobra.Command, provider string, fields []credentialField) (string, error) {
	values := map[string]string{}
	for _, f := range fields {
		if !cmd.Flags().Changed(f.flag) {
			continue
		}
		value, err := cmd.Flags().GetString(f.flag)
		if err != nil {
			return "", err
		}
		if value == "" {
			return "", errors.New("credential fields must be nonempty")
		}
		values[f.key] = value
	}
	if raw, ok := os.LookupEnv(credential.CandidateEnv); ok {
		if len(values) > 0 {
			return "", errors.New("choose either credential flags or the candidate environment variable")
		}
		return raw, nil
	}
	switch provider {
	case "slack", "hubspot", "github", "gitlab", "gcp", "cloudflare", "openai", "gemini", "anthropic", "openrouter", "huggingface", "replicate":
		for _, key := range []string{"accessToken", "apiToken", "apiKey"} {
			if token, ok := values[key]; ok {
				if len(values) != 1 {
					return "", errors.New("choose either an access token or service account fields")
				}
				return token, nil
			}
		}
	}
	if provider == "gcp" {
		values["type"] = "service_account"
	}
	if len(values) == 0 {
		return "", errors.New("credential fields are required")
	}
	raw, err := json.Marshal(values)
	return string(raw), err
}
