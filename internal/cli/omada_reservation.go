package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jpvelasco/nyx/internal/providers"
	"github.com/jpvelasco/nyx/internal/service"
)

type omadaReservationFlags struct {
	clientMAC, networkID, ip, expectedState string
}

func (f *omadaReservationFlags) bind(cmd *cobra.Command, withState bool) {
	cmd.Flags().StringVar(&f.clientMAC, "client-mac", "", "Client MAC (colon or dash separators)")
	cmd.Flags().StringVar(&f.networkID, "network-id", "", "LAN network id from list-networks")
	cmd.Flags().StringVar(&f.ip, "ip", "", "IPv4 address to reserve inside the network's subnet")
	if withState {
		cmd.Flags().StringVar(&f.expectedState, "expected-state", "", "state_token from a read or plan; required for a real apply")
	}
	addOmadaProviderFlags(cmd)
}

func (f omadaReservationFlags) request() (service.OmadaClientReservationRequest, error) {
	for name, v := range map[string]string{"--client-mac": f.clientMAC, "--network-id": f.networkID, "--ip": f.ip} {
		if strings.TrimSpace(v) == "" {
			return service.OmadaClientReservationRequest{}, fmt.Errorf("%s is required", name)
		}
	}
	return service.OmadaClientReservationRequest{ClientMAC: f.clientMAC, NetworkID: f.networkID, IP: f.ip, ExpectedState: f.expectedState}, nil
}

func buildOmadaClientReservationCmd() *cobra.Command {
	var mac string
	cmd := &cobra.Command{
		Use:   "client-reservation",
		Short: "Read a client's per-client fixed-address (DHCP reservation) setting",
		RunE: func(_ *cobra.Command, _ []string) error {
			if strings.TrimSpace(mac) == "" {
				return fmt.Errorf("--client-mac is required")
			}
			return withProviderSession("omada", func(ctx context.Context, opts providers.ImportOptions) error {
				res, err := service.NewOmadaService().GetClientReservation(ctx, toOmadaOptions(opts), mac)
				if err != nil {
					return err
				}
				return printJSON(res)
			})
		},
	}
	cmd.Flags().StringVar(&mac, "client-mac", "", "Client MAC (colon or dash separators)")
	addOmadaProviderFlags(cmd)
	return cmd
}

func buildOmadaPlanClientReservationCmd() *cobra.Command {
	var f omadaReservationFlags
	cmd := &cobra.Command{
		Use:   "plan-client-reservation",
		Short: "Validate a per-client DHCP reservation without changing anything (read-only)",
		RunE: func(_ *cobra.Command, _ []string) error {
			req, err := f.request()
			if err != nil {
				return err
			}
			return withProviderSession("omada", func(ctx context.Context, opts providers.ImportOptions) error {
				plan, err := service.NewOmadaService().PlanClientReservation(ctx, toOmadaOptions(opts), req)
				if err != nil {
					return err
				}
				return printJSON(plan)
			})
		},
	}
	f.bind(cmd, false)
	return cmd
}

func buildOmadaApplyClientReservationCmd() *cobra.Command {
	var f omadaReservationFlags
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "apply-client-reservation",
		Short: "Apply a per-client DHCP reservation. Dry-run by default; real changes are refused as unverified",
		RunE: func(_ *cobra.Command, _ []string) error {
			req, err := f.request()
			if err != nil {
				return err
			}
			return withProviderSession("omada", func(ctx context.Context, opts providers.ImportOptions) error {
				res, err := service.NewOmadaService().ApplyClientReservation(ctx, toOmadaOptions(opts), req, dryRun)
				if err != nil {
					return err
				}
				return printJSON(res)
			})
		},
	}
	f.bind(cmd, true)
	addDryRunFlag(cmd, &dryRun)
	return cmd
}
