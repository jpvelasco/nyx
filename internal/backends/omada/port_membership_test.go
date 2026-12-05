package omada

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestEffectivePortMembership(t *testing.T) {
	profile := LanProfile{ID: "all", NativeNetworkID: "trusted", TagNetworkIDs: []string{"gaming", "media"}, UntagNetworkIDs: []string{"trusted"}}
	details := []SwitchNetworkDetail{
		{ID: "trusted", NativePorts: []int{1, 2}, TagPorts: []int{}, UntagPorts: []int{1, 2}},
		{ID: "gaming", NativePorts: []int{}, TagPorts: []int{2}, UntagPorts: []int{}},
		{ID: "media", NativePorts: []int{}, TagPorts: []int{}, UntagPorts: []int{}},
	}

	tests := []struct {
		name string
		port SwitchPort
		rows []SwitchNetworkDetail
		want *PortMembership
	}{
		{"access override", SwitchPort{Port: 1, ProfileID: "all", ProfileOverride: true}, details, &PortMembership{Native: "trusted", Tagged: []string{}, Untagged: []string{"trusted"}, Source: "switch networks"}},
		{"trunk override", SwitchPort{Port: 2, ProfileID: "all", ProfileOverride: true}, details, &PortMembership{Native: "trusted", Tagged: []string{"gaming"}, Untagged: []string{"trusted"}, Source: "switch networks"}},
		{"inherited", SwitchPort{Port: 3, ProfileID: "all", ProfileOverrideKnown: true}, nil, &PortMembership{Native: "trusted", Tagged: []string{"gaming", "media"}, Untagged: []string{"trusted"}, Source: "bound profile"}},
		{"unresolved override", SwitchPort{Port: 1, ProfileID: "all", ProfileOverride: true}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EffectivePortMembership(tt.port, []LanProfile{profile}, tt.rows)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("membership = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestPopulatePortMembership(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/switches/02-aa-bb-cc-dd-02/networks-detail") {
			t.Errorf("unexpected endpoint %s", r.URL.Path)
		}

		writeEnvelope(w, 0, "", `{"totalRows":2,"data":[
			{"id":"trusted","isolation":true,"portLagNetworkInfo":{"nativePorts":[1],"tagPorts":[],"untagPorts":[1]}},
			{"id":"gaming","portLagNetworkInfo":{"nativePorts":[],"tagPorts":[],"untagPorts":[]}}]}`)
	}))
	ports := []SwitchPort{{Port: 1, SwitchMAC: "02:aa:bb:cc:dd:02", ProfileID: "all", ProfileOverride: true}}
	c.PopulatePortMembership(context.Background(), "site", ports, []LanProfile{{ID: "all", NativeNetworkID: "trusted", TagNetworkIDs: []string{"gaming"}}})
	if ports[0].Membership == nil || ports[0].Membership.Native != "trusted" || len(ports[0].Membership.Tagged) != 0 {
		t.Fatalf("effective membership = %#v", ports[0].Membership)
	}
	if !ports[0].Membership.SwitchIsolation["trusted"] {
		t.Fatal("switch-scoped isolation was not retained")
	}
}

func TestCurrentMembershipPrefersEffectiveEvidence(t *testing.T) {
	profile := LanProfile{ID: "all", NativeNetworkID: "trusted", TagNetworkIDs: []string{"gaming"}, UntagNetworkIDs: []string{"trusted"}}
	effective := &PortMembership{Native: "trusted", Tagged: []string{}, Untagged: []string{"trusted"}, Source: "switch networks"}
	port := SwitchPort{Port: 1, ProfileID: "all", ProfileOverride: true, Membership: effective}
	if got := port.CurrentMembership([]LanProfile{profile}); got != effective {
		t.Fatal("effective evidence was replaced by the bound profile")
	}
	port.Membership = nil
	if got := port.CurrentMembership([]LanProfile{profile}); got != nil {
		t.Fatal("unresolved override was replaced by the bound profile")
	}
	port.ProfileOverride, port.ProfileOverrideKnown = false, true
	if got := port.CurrentMembership([]LanProfile{profile}); got == nil || got.Source != "bound profile" {
		t.Fatal("known inherited membership was not resolved")
	}
}

func TestMissingOverrideFlagDoesNotImplyInheritedMembership(t *testing.T) {
	var port SwitchPort
	if err := json.Unmarshal([]byte(`{"port":1,"profileId":"all"}`), &port); err != nil {
		t.Fatal(err)
	}
	profiles := []LanProfile{{ID: "all", NativeNetworkID: "trusted"}}
	if got := EffectivePortMembership(port, profiles, nil); got != nil {
		t.Fatalf("missing override flag produced inherited membership: %#v", got)
	}
}

func TestMissingProfileMembershipIsUnknown(t *testing.T) {
	port := SwitchPort{Port: 1, ProfileID: "all", ProfileOverrideKnown: true}
	if got := EffectivePortMembership(port, []LanProfile{{ID: "all", NativeNetworkID: "trusted"}}, nil); got != nil {
		t.Fatalf("incomplete profile produced membership: %#v", got)
	}
}

func TestConflictingProfileMembershipIsUnknown(t *testing.T) {
	port := SwitchPort{Port: 1, ProfileID: "all", ProfileOverrideKnown: true}
	profiles := []LanProfile{{ID: "all", NativeNetworkID: "trusted", TagNetworkIDs: []string{"trusted"}, UntagNetworkIDs: []string{"trusted"}}}
	if got := EffectivePortMembership(port, profiles, nil); got != nil {
		t.Fatalf("conflicting profile produced membership: %#v", got)
	}
}

func TestEffectiveMembershipRejectsIncompleteEvidence(t *testing.T) {
	port := SwitchPort{Port: 1, ProfileOverride: true}
	for _, rows := range [][]SwitchNetworkDetail{
		{{ID: "trusted", NativePorts: []int{1}, UntagPorts: []int{1}}},
		{{ID: "trusted", NativePorts: []int{1}, TagPorts: []int{1}, UntagPorts: []int{1}}},
		{{ID: "trusted", NativePorts: []int{1}, TagPorts: []int{}, UntagPorts: []int{1}}, {ID: "trusted", NativePorts: []int{}, TagPorts: []int{}, UntagPorts: []int{}}},
	} {
		if got := EffectivePortMembership(port, nil, rows); got != nil {
			t.Fatalf("incomplete or conflicting evidence produced %#v", got)
		}

	}
}

func TestSwitchNetworkDetailsRejectsIncompleteAndUnsupported(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"missing port info", `[{"id":"trusted"}]`},
		{"lag membership", `[{"id":"trusted","portLagNetworkInfo":{"nativeLags":[1]}}]`},
		{"stack membership", `[{"id":"trusted","portLagNetworkInfo":{"nativeStPorts":["1/0/1"]}}]`},
		{"incomplete page", `{"totalRows":2,"data":[{"id":"trusted","portLagNetworkInfo":{}}]}`},
		{"missing total", `{"data":[{"id":"trusted","portLagNetworkInfo":{}}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") != "1" {
					writeEnvelope(w, 0, "", `{"totalRows":2,"data":[]}`)
					return
				}
				writeEnvelope(w, 0, "", tt.body)
			}))
			if _, err := c.GetSwitchNetworkDetails(context.Background(), "site", "02:aa:bb:cc:dd:02"); err == nil {
				t.Fatal("incomplete or unsupported detail accepted")
			}
		})
	}
}
