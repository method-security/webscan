package cmd

import (
	"errors"
	"os"
	"strings"

	"github.com/Method-Security/webscan/internal/config"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func configureDiscoverClientCertificate(cmd *cobra.Command) error {
	encoded, bundleProvided, err := clientCertificateValue(cmd, "client-p12-base64", "client-certificate-env-var")
	if err != nil {
		return err
	}
	password, passwordProvided, err := clientCertificateValue(cmd, "client-p12-password", "client-certificate-password-env-var")
	if err != nil {
		return err
	}
	if !bundleProvided {
		if passwordProvided {
			return errors.New("--client-p12-password requires --client-p12-base64 or --client-certificate-env-var")
		}
		return nil
	}
	if cmd.Name() == "application" || cmd.Name() == "saas" {
		return errors.New("client certificate flags are supported only by standard HTTP discover commands; application and saas are not supported")
	}
	if cmd.Flags().Lookup("request-method") != nil {
		method, err := cmd.Flags().GetString("request-method")
		if err != nil {
			return err
		}
		if !strings.EqualFold(method, "standard") {
			return errors.New("client certificate flags require --request-method STANDARD; browser-backed modes are not supported")
		}
	}
	var targets []string
	if cmd.Flags().Lookup("targets") != nil {
		targets, err = cmd.Flags().GetStringSlice("targets")
	} else if cmd.Flags().Lookup("target") != nil {
		var target string
		target, err = cmd.Flags().GetString("target")
		targets = []string{target}
	}
	if err != nil {
		return err
	}
	if cmd.Name() == "probe" {
		filteredTargets := make([]string, 0, len(targets))
		for _, target := range targets {
			if !strings.HasPrefix(strings.ToLower(target), "http://") {
				filteredTargets = append(filteredTargets, target)
			}
		}
		if len(filteredTargets) == 0 {
			return errors.New("no targets remain after skipping HTTP targets for client certificate authentication")
		}
		if err := cmd.Flags().Lookup("targets").Value.(pflag.SliceValue).Replace(filteredTargets); err != nil {
			return err
		}
		targets = filteredTargets
		protocol, err := cmd.Flags().GetString("protocol")
		if err != nil {
			return err
		}
		if protocol != "" && !strings.EqualFold(protocol, "https") {
			return errors.New("client certificate flags require HTTPS probing")
		}
		if err := cmd.Flags().Set("protocol", "HTTPS"); err != nil {
			return err
		}
	}
	ctx, err := config.WithClientCertificate(cmd.Context(), encoded, password, targets)
	if err != nil {
		return err
	}
	cmd.SetContext(ctx)
	return nil
}

// clientCertificateValue resolves an explicit value or a named environment variable.
func clientCertificateValue(cmd *cobra.Command, valueFlag, envFlag string) (string, bool, error) {
	value, err := cmd.Flags().GetString(valueFlag)
	if err != nil {
		return "", false, err
	}
	name, err := cmd.Flags().GetString(envFlag)
	if err != nil {
		return "", false, err
	}
	if cmd.Flags().Changed(valueFlag) && cmd.Flags().Changed(envFlag) {
		return "", false, errors.New("client certificate value and environment-variable flags are mutually exclusive")
	}
	if cmd.Flags().Changed(envFlag) {
		if name == "" {
			return "", false, errors.New("client certificate environment-variable name must not be empty")
		}
		resolved, exists := os.LookupEnv(name)
		if !exists {
			return "", false, errors.New("client certificate environment variable is not set")
		}
		return resolved, true, nil
	}
	return value, cmd.Flags().Changed(valueFlag), nil
}

// Only variable names, never their secret contents, belong in report configs.
func clientCertificateEnvironmentNames(cmd *cobra.Command) (*string, *string) {
	var bundle, password *string
	if cmd.Flags().Changed("client-certificate-env-var") {
		name, _ := cmd.Flags().GetString("client-certificate-env-var")
		bundle = &name
	}
	if cmd.Flags().Changed("client-certificate-password-env-var") {
		name, _ := cmd.Flags().GetString("client-certificate-password-env-var")
		password = &name
	}
	return bundle, password
}
