package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/jpvelasco/nyx/internal/service"
)

type serviceTriageFlags struct {
	host, scheme, healthPath, readinessPath, evidenceSource string
	port                                                    int
	skipTLS                                                 bool
	readTimeout                                             time.Duration
}

func (f serviceTriageFlags) request() service.ServiceTriageRequest {
	return service.ServiceTriageRequest{
		Host: f.host, Port: f.port, Scheme: f.scheme, HealthPath: f.healthPath,
		ReadinessPath: f.readinessPath, SkipTLSVerify: f.skipTLS, Timeout: f.readTimeout,
		EvidenceSource: f.evidenceSource, SpecFile: specFile,
	}
}

func buildServiceTriageCmd() *cobra.Command {
	var f serviceTriageFlags
	cmd := &cobra.Command{
		Use:   "service-triage",
		Short: "Triage one service endpoint: ICMP, TCP, and HTTP results kept separate (read-only)",
		Example: `  nyx service-triage --target 10.0.30.10 --port 8080
  nyx service-triage --target 10.0.30.10 --port 8443 --scheme https --health-path /healthz --readiness-path /ready
  nyx service-triage --target 10.0.30.10 --port 8080 --evidence-source lab-host --spec site.yaml`,
		RunE: func(_ *cobra.Command, _ []string) error {
			if f.host == "" || f.port == 0 {
				return fmt.Errorf("--target and --port are required")
			}
			dur, err := parseTimeoutFlag(timeout)
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(context.Background(), dur)
			defer cancel()
			report, err := service.NewCheckService().TriageService(ctx, f.request())
			if err != nil {
				return err
			}
			return printJSON(report)
		},
	}
	cmd.Flags().StringVar(&f.host, "target", "", "Service IP address (names are rejected so DNS failures stay separate)")
	cmd.Flags().IntVar(&f.port, "port", 0, "Service TCP port")
	cmd.Flags().StringVar(&f.scheme, "scheme", "", "Optional http or https; enables the HTTP reads")
	cmd.Flags().StringVar(&f.healthPath, "health-path", "/", "GET path for the health read")
	cmd.Flags().StringVar(&f.readinessPath, "readiness-path", "", "Optional GET path for a separate readiness read")
	cmd.Flags().BoolVar(&f.skipTLS, "skip-tls-verify", false, "Skip TLS verification for the HTTPS reads")
	cmd.Flags().StringVar(&f.evidenceSource, "evidence-source", "", "Opt in to read-only host and container-network evidence from this source: 'local' (Linux) or a probe name from --spec. Off by default")
	cmd.Flags().DurationVar(&f.readTimeout, "read-timeout", 0, "Per-read timeout (default 5s, max 15s)")
	return cmd
}

func init() { rootCmd.AddCommand(buildServiceTriageCmd()) }
