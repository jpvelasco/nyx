package omada

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGetClientFixedAddress(t *testing.T) {
	const prefix = "/openapi/v1/controller/sites/site/clients/"
	bodies := map[string]string{
		"02-aa-bb-cc-dd-01": `{"errorCode":0,"result":{"ipSetting":{"useFixedAddr":true,"netId":"n2","ip":"10.0.60.20","serverType":1,"serverMac":"02:aa:bb:cc:dd:00"}}}`,
		"02-aa-bb-cc-dd-02": `{"errorCode":0,"result":{"ipSetting":{"useFixedAddr":false,"serverType":"gateway"}}}`,
		"02-aa-bb-cc-dd-03": `{"errorCode":0,"result":{"mac":"02-aa-bb-cc-dd-03"}}`,
		"02-aa-bb-cc-dd-04": `{"errorCode":-1,"msg":"denied"}`,
	}
	c := &Client{host: "controller.example", omadaCID: "controller", token: "fixture"}
	c.httpClient = &http.Client{Transport: defenseTransport(func(r *http.Request) (*http.Response, error) {
		body, ok := bodies[strings.TrimPrefix(r.URL.Path, prefix)]
		if !ok || r.Method != http.MethodGet {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}

	fixed, err := c.GetClientFixedAddress(t.Context(), "site", "02:AA:BB:CC:DD:01")
	if err != nil || fixed.UseFixedAddr == nil || !*fixed.UseFixedAddr || fixed.NetworkID != "n2" || fixed.IP != "10.0.60.20" || fixed.ServerType != "1" || fixed.ServerMAC != "02:aa:bb:cc:dd:00" {
		t.Fatalf("fixed = %+v, err = %v", fixed, err)
	}
	off, err := c.GetClientFixedAddress(t.Context(), "site", "02:aa:bb:cc:dd:02")
	if err != nil || off.UseFixedAddr == nil || *off.UseFixedAddr || off.ServerType != "gateway" {
		t.Fatalf("off = %+v, err = %v (textual serverType must be preserved)", off, err)
	}
	absent, err := c.GetClientFixedAddress(t.Context(), "site", "02:aa:bb:cc:dd:03")
	if err != nil || absent.UseFixedAddr != nil {
		t.Fatalf("a record without ipSetting must read as unknown, got %+v, %v", absent, err)
	}
	if _, err := c.GetClientFixedAddress(t.Context(), "site", "02:aa:bb:cc:dd:04"); err == nil {
		t.Fatal("a controller error must surface")
	}
	if _, err := c.GetClientFixedAddress(t.Context(), "site", "not-a-mac"); err == nil {
		t.Fatal("an invalid MAC must be rejected before any request")
	}
}

func TestSetClientFixedAddress(t *testing.T) {
	c := &Client{host: "controller.example", omadaCID: "controller", token: "fixture"}
	var capturedMethod string
	var capturedPath string
	
	c.httpClient = &http.Client{Transport: defenseTransport(func(r *http.Request) (*http.Response, error) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		
		// Verify the payload
		if r.Method != http.MethodPatch {
			t.Errorf("expected PATCH, got %s", r.Method)
		}
		
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"errorCode":0,"result":null}`)),
		}, nil
	})}
	
	enabled := true
	setting := ClientFixedAddress{
		UseFixedAddr: &enabled,
		NetworkID:    "n2",
		IP:           "10.0.60.20",
	}
	
	err := c.SetClientFixedAddress(t.Context(), "site", "02:AA:BB:CC:DD:01", setting)
	if err != nil {
		t.Fatalf("SetClientFixedAddress: %v", err)
	}
	
	if capturedMethod != http.MethodPatch {
		t.Errorf("method = %s, want PATCH", capturedMethod)
	}
	
	// Verify the path includes the network prefix and update-ipSetting suffix
	wantPath := "/openapi/v1/controller/network/sites/site/cmd/clients/02-aa-bb-cc-dd-01/update-ipSetting"
	if capturedPath != wantPath {
		t.Errorf("path = %s, want %s", capturedPath, wantPath)
	}
}

func TestSetClientFixedAddress_TurnOff(t *testing.T) {
	c := &Client{host: "controller.example", omadaCID: "controller", token: "fixture"}
	var capturedMethod string
	
	c.httpClient = &http.Client{Transport: defenseTransport(func(r *http.Request) (*http.Response, error) {
		capturedMethod = r.Method
		
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"errorCode":0,"result":null}`)),
		}, nil
	})}
	
	disabled := false
	setting := ClientFixedAddress{
		UseFixedAddr: &disabled,
	}
	
	err := c.SetClientFixedAddress(t.Context(), "site", "02:AA:BB:CC:DD:01", setting)
	if err != nil {
		t.Fatalf("SetClientFixedAddress: %v", err)
	}
	
	if capturedMethod != http.MethodPatch {
		t.Errorf("method = %s, want PATCH", capturedMethod)
	}
}

func TestSetClientFixedAddress_InvalidMAC(t *testing.T) {
	c := &Client{host: "controller.example", omadaCID: "controller", token: "fixture"}
	
	enabled := true
	setting := ClientFixedAddress{
		UseFixedAddr: &enabled,
		NetworkID:    "n2",
		IP:           "10.0.60.20",
	}
	
	err := c.SetClientFixedAddress(t.Context(), "site", "not-a-mac", setting)
	if err == nil {
		t.Fatal("invalid MAC must be rejected before any request")
	}
}
