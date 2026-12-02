package cmd

import (
	"errors"
	"os"
	"strings"

	"github.com/Method-Security/webscan/internal/config"
	"github.com/spf13/cobra"
)

func configureDiscoverClientCertificate(cmd *cobra.Command) error {
	fromEnvironment, err := cmd.Flags().GetBool("client-p12-from-env")
	if err != nil {
		return err
	}
	encoded, err := cmd.Flags().GetString("client-p12-base64")
	if err != nil {
		return err
	}
	password, err := cmd.Flags().GetString("client-p12-password")
	if err != nil {
		return err
	}
	bundleProvided := cmd.Flags().Changed("client-p12-base64")
	if !bundleProvided {
		encoded, bundleProvided = os.LookupEnv("WEBSCAN_CLIENT_P12_BASE64")
	}
	passwordProvided := cmd.Flags().Changed("client-p12-password")
	if !passwordProvided {
		password, passwordProvided = os.LookupEnv("WEBSCAN_CLIENT_P12_PASSWORD")
	}
	if !bundleProvided {
		if fromEnvironment {
			return errors.New("--client-p12-from-env requires WEBSCAN_CLIENT_P12_BASE64")
		}
		if passwordProvided {
			return errors.New("--client-p12-password requires --client-p12-base64")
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
