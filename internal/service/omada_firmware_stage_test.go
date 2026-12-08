package service

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStagedFirmwareBindingAndReboot(t *testing.T) {
	var started atomic.Bool
	var uploaded atomic.Int32
	var identityMissing atomic.Bool
	var rejectStart atomic.Bool
	ts := omadaTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/openapi/authorize/token":
			writeOmadaEnvelope(w, 0, `{"accessToken":"fixture"}`)
		case strings.HasSuffix(r.URL.Path, "/sites"):
			writeOmadaEnvelope(w, 0, `[{"id":"site","name":"management"},{"id":"other","name":"trusted"}]`)
		case strings.HasSuffix(r.URL.Path, "/grid/devices/upgradeable"):
			writeOmadaEnvelope(w, 0, `{"totalRows":0,"data":[]}`)
		case strings.HasSuffix(r.URL.Path, "/networks/devices"):
			if identityMissing.Load() {
				writeOmadaEnvelope(w, 0, `[{"mac":"AA-BB-CC-DD-EE-00","firmwareVersion":"fixture-current"}]`)
				return
			}
			v := "fixture-current"
			if started.Load() {
				v = "fixture-next"
			}
			writeOmadaEnvelope(w, 0, `[{"mac":"AA-BB-CC-DD-EE-00","model":"fixture-model","showModel":"fixture-rev","firmwareVersion":"`+v+`"}]`)
		case strings.HasSuffix(r.URL.Path, "/devices/upgrade-file"):
			uploaded.Add(1)
			writeOmadaEnvelope(w, 0, `{"fileId":"image"}`)
		case strings.HasSuffix(r.URL.Path, "/start-manually-upgrade"):
			if rejectStart.Load() {
				http.Error(w, "private.example", http.StatusForbidden)
				return
			}
			started.Store(true)
			writeOmadaEnvelope(w, 0, `{"taskId":"task"}`)
		case strings.HasSuffix(r.URL.Path, "/manually-upgrade-tasks/task"):
			writeOmadaEnvelope(w, 0, `{"finished":true}`)
		default:
			t.Error("unexpected endpoint")
			http.NotFound(w, r)
		}
	})
	svc := NewOmadaService()
	dir := t.TempDir()
	opts := OmadaOptions{Host: ts.URL, Site: "management", SkipTLSVerify: true}
	id, err := svc.StageFirmware(t.Context(), opts, dir, "AA-BB-CC-DD-EE-00", "fixture-next", strings.NewReader("synthetic image"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StageFirmware(t.Context(), opts, dir, "AA-BB-CC-DD-EE-01", "fixture-next", strings.NewReader("image")); err == nil {
		t.Fatal("staged a device absent from the selected site")
	}
	identityMissing.Store(true)
	if _, err := svc.StageFirmware(t.Context(), opts, dir, "AA-BB-CC-DD-EE-00", "fixture-next", strings.NewReader("image")); err == nil {
		t.Fatal("staged an unknown model")
	}
	if _, err := svc.UpgradeStagedFirmware(t.Context(), opts, dir, id, true); err == nil || uploaded.Load() != 0 {
		t.Fatal("accepted changed device identity")
	}
	identityMissing.Store(false)
	for _, tc := range []struct {
		name    string
		o       OmadaOptions
		ref     string
		confirm bool
		want    string
	}{{"dry run", opts, id, false, "dry_run"}, {"model unverified", opts, id, true, "hardware_support_unverified"}, {"bad ref", opts, "../image", true, ""}, {"other host", OmadaOptions{Host: "other.example", Site: "management"}, id, true, ""}, {"other site", OmadaOptions{Host: ts.URL, Site: "trusted", SkipTLSVerify: true}, id, true, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := svc.UpgradeStagedFirmware(t.Context(), tc.o, dir, tc.ref, tc.confirm)
			if (err != nil) != (tc.want == "") || out.Status != tc.want || uploaded.Load() != 0 {
				t.Fatalf("result %+v, %v", out, err)
			}
			b, _ := json.Marshal(out)
			if strings.Contains(string(b), "fixture-model") || strings.Contains(string(b), id) {
				t.Error("private stage evidence in result")
			}
		})
	}
	supported := func(model, rev string) bool { return model == "fixture-model" && rev == "fixture-rev" }
	rejectStart.Store(true)
	out, err := svc.upgradeStaged(t.Context(), opts, dir, id, true, supported)
	if err == nil || out.Status != "unverified" || started.Load() || uploaded.Load() != 1 || strings.Contains(err.Error(), "private.example") {
		t.Fatal("unconfirmed activation reported as successful or exposed the vendor message")
	}
	rejectStart.Store(false)
	out, err = svc.upgradeStaged(t.Context(), opts, dir, id, true, supported)
	if err != nil || out.Status != "verified" || out.Observed != "fixture-next" || uploaded.Load() != 2 {
		t.Fatalf("readback %+v, %v", out, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	b, err := root.ReadFile(id)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	if err := root.WriteFile(id, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpgradeStagedFirmware(t.Context(), opts, dir, id, true); err == nil {
		t.Fatal("changed image accepted")
	}
}

func TestStagedFirmwareFileValidation(t *testing.T) {
	svc := NewOmadaService()
	dir := t.TempDir()
	opts := OmadaOptions{Site: "management"}
	for _, tc := range []struct{ mac, version, image string }{{"invalid", "next", "fixture"}, {"AA-BB-CC-DD-EE-00", "", "fixture"}, {"AA-BB-CC-DD-EE-00", "next", ""}} {
		if _, err := svc.StageFirmware(t.Context(), opts, dir, tc.mac, tc.version, strings.NewReader(tc.image)); err == nil {
			t.Fatal("accepted invalid stage")
		}
	}
	ref := strings.Repeat("A", 26)
	if _, _, err := loadFirmware(dir, ref); err == nil {
		t.Fatal("nonexistent image")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, bad := range []string{"invalid\nimage", "{}\n", "{}\nimage"} {
		if err := root.WriteFile(ref, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadFirmware(dir, ref); err == nil {
			t.Fatal("corrupt manifest accepted")
		}
	}
	if _, err := saveFirmware(filepath.Join(dir, ref, "firmware"), stagedFirmware{}, []byte("fixture")); err == nil {
		t.Fatal("created a stage through a regular file")
	}
}
