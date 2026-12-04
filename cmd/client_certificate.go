package cmd

import (
	"errors"
	"os"
	"strings"

	"github.com/Method-Security/webscan/internal/config"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func (a *WebScan) clientCertificatePreRunE(cmd *cobra.Command, args []string) error {
	if err := a.RootCmd.PersistentPreRunE(cmd, args); err != nil {
		return err
	}
	if err := configureClientCertificate(cmd); err != nil {
		a.OutputSignal.AddError(err)
		// Cobra skips post-run hooks on pre-run errors, so emit the error signal here.
		if a.RootCmd.PersistentPostRunE != nil {
			return errors.Join(err, a.RootCmd.PersistentPostRunE(cmd, args))
		}
		return err
	}
	return nil
}

func configureClientCertificate(cmd *cobra.Command) error {
	combinedPEM, pemProvided, err := clientCertificateValue(cmd, "client-pem", "client-pem-env-var")
	if err != nil {
		return err
	}
	encoded, bundleProvided, err := clientCertificateValue(cmd, "client-p12-base64", "client-p12-base64-env-var")
	if err != nil {
		return err
	}
	password, passwordProvided, err := clientCertificateValue(cmd, "client-p12-password", "client-p12-password-env-var")
	if err != nil {
		return err
	}
	if pemProvided && (bundleProvided || passwordProvided) {
		return errors.New("client PEM flags cannot be combined with P12 bundle or password flags")
	}
	if !bundleProvided && !pemProvided {
		if passwordProvided {
			return errors.New("--client-p12-password requires --client-p12-base64 or --client-p12-base64-env-var")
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
	configure := config.WithClientCertificate
	if cmd.Name() == "probe" {
		configure = config.WithProbeClientCertificate
	}
	ctx := cmd.Context()
	if pemProvided {
		configurePEM := config.WithPEMClientCertificate
		if cmd.Name() == "probe" {
			configurePEM = config.WithProbePEMClientCertificate
		}
		ctx, err = configurePEM(ctx, combinedPEM, targets)
	} else {
		ctx, err = configure(ctx, encoded, password, targets)
	}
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
	if cmd.Flags().Changed("client-p12-base64-env-var") {
		name, _ := cmd.Flags().GetString("client-p12-base64-env-var")
		bundle = &name
	}
	if cmd.Flags().Changed("client-p12-password-env-var") {
		name, _ := cmd.Flags().GetString("client-p12-password-env-var")
		password = &name
	}
	return bundle, password
}

func addClientCertificateFlags(flags *pflag.FlagSet) {
	flags.String("client-pem", "", "Combined PEM text containing the client certificate, optional chain, and matching unencrypted private key; scoped to explicit HTTPS targets")
	flags.String("client-pem-env-var", "", "Name of the environment variable containing the combined client PEM text")
	flags.String("client-p12-base64", "", "Base64-encoded PKCS#12 (.p12/.pfx) bundle containing the client certificate and private key; standard HTTP modes only, scoped to explicit HTTPS targets")
	flags.String("client-p12-password", "", "Password for the PKCS#12 client identity (optional; sensitive)")
	flags.String("client-p12-base64-env-var", "", "Name of the environment variable containing the base64-encoded PKCS#12 (.p12/.pfx) bundle containing the client certificate and private key")
	flags.String("client-p12-password-env-var", "", "Name of the environment variable containing the PKCS#12 password (optional)")
}

func clientPEMEnvironmentName(cmd *cobra.Command) *string {
	if !cmd.Flags().Changed("client-pem-env-var") {
		return nil
	}
	name, _ := cmd.Flags().GetString("client-pem-env-var")
	return &name
}
