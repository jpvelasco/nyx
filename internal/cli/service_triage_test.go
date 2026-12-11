package cli

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

func TestServiceTriageCommand(t *testing.T) {
	saveRestoreGlobals(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	defer l.Close()

	cmd := buildServiceTriageCmd()
	_ = cmd.Flags().Set("target", "127.0.0.1")
	_ = cmd.Flags().Set("port", strconv.Itoa(port))
	_ = cmd.Flags().Set("read-timeout", "2s")
	timeout = "30s"
	out := captureStdout(func() {
		if err := cmd.RunE(cmd, nil); err != nil {
			t.Fatalf("service-triage: %v", err)
		}
	})
	for _, want := range []string{`"tcp"`, `"status": "open"`, `"inference"`, `"not_attempted"`, `"limits"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %s:\n%s", want, out)
		}
	}
}

func TestServiceTriageCommandRejectsBadInput(t *testing.T) {
	saveRestoreGlobals(t)
	timeout = "30s"
	for name, flags := range map[string][2]string{
		"no flags": {"", ""},
		"hostname": {"service.example", "80"},
		"bad port": {"192.0.2.10", "70000"},
	} {
		cmd := buildServiceTriageCmd()
		if flags[0] != "" {
			_ = cmd.Flags().Set("target", flags[0])
			_ = cmd.Flags().Set("port", flags[1])
		}
		if err := cmd.RunE(cmd, nil); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
	timeout = "not-a-duration"
	cmd := buildServiceTriageCmd()
	_ = cmd.Flags().Set("target", "192.0.2.10")
	_ = cmd.Flags().Set("port", "80")
	if err := cmd.RunE(cmd, nil); err == nil {
		t.Error("an invalid --timeout must be rejected")
	}
}

func TestServiceTriageEvidenceSourceMustBeExplicit(t *testing.T) {
	saveRestoreGlobals(t)
	timeout = "30s"
	for name, spec := range map[string]string{"probe needs a spec": "", "unknown probe": "testdata-missing.yaml"} {
		specFile = spec
		cmd := buildServiceTriageCmd()
		_ = cmd.Flags().Set("target", "192.0.2.10")
		_ = cmd.Flags().Set("port", "80")
		_ = cmd.Flags().Set("evidence-source", "lab")
		if err := cmd.RunE(cmd, nil); err == nil {
			t.Errorf("%s: an unresolvable evidence source must be refused before any probing", name)
		}
	}
}
