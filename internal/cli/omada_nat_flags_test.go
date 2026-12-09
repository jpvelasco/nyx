package cli

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// #417 — plan-nat and apply-nat must expose the same provider surface as every
// other Omada subcommand (host, profile, credentials, site, TLS options).
func TestOmadaNatCommandsExposeProviderFlags(t *testing.T) {
	saveRestoreGlobals(t)
	ref := &cobra.Command{Use: "ref"}
	addOmadaProviderFlags(ref)
	var want []string
	ref.Flags().VisitAll(func(f *pflag.Flag) { want = append(want, f.Name) })
	if len(want) < 7 {
		t.Fatalf("reference provider flag set looks wrong: %v", want)
	}
	for _, name := range []string{"host", "profile", "client-id", "client-secret", "site", "skip-tls-verify", "ca-cert"} {
		if ref.Flags().Lookup(name) == nil {
			t.Fatalf("reference provider flags lack %q", name)
		}
	}
	for _, build := range []func() *cobra.Command{buildOmadaPlanNatCmd, buildOmadaApplyNatCmd} {
		cmd := build()
		for _, name := range want {
			if cmd.Flags().Lookup(name) == nil {
				t.Errorf("%s lacks --%s", cmd.Name(), name)
			}
		}
		args := []string{"--host", "controller.example", "--profile", "lab", "--site", "lab-site", "--client-id", "id", "--client-secret", "secret", "--skip-tls-verify", "--ca-cert", "ca.pem", "--operation", "port_forward"}
		if err := cmd.ParseFlags(args); err != nil {
			t.Errorf("%s rejected provider flags: %v", cmd.Name(), err)
		}
	}
}
