// Package omadaprovider implements the providers.Provider interface for TP-Link Omada SDN controllers (v6+).
package omadaprovider

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jpvelasco/nyx/internal/audit"
	omadabackend "github.com/jpvelasco/nyx/internal/backends/omada"
	"github.com/jpvelasco/nyx/internal/intent"
	"github.com/jpvelasco/nyx/internal/models"
	providers "github.com/jpvelasco/nyx/internal/providers"
)

// ProviderName is the registry identifier for the Omada provider.
const ProviderName = "omada"

// newProviderClient builds the backend client from the shared import
// options, so --debug and the operation logger reach every provider
// surface (info, inventory, check, acl_check, nat_check, apply).
func newProviderClient(ctx context.Context, opts providers.ImportOptions) (*omadabackend.Client, error) {
	client, err := omadabackend.NewClient(ctx, opts.Host, opts.SkipTLSVerify, opts.CACertPath)
	if err != nil {
		return nil, err
	}
	client.Debug = opts.Debug
	client.SetLogger(opts.Logger)
	return client, nil
}

// OmadaProvider implements providers.Provider for TP-Link Omada SDN controllers.
type OmadaProvider struct{}

// Name returns the provider identifier "omada".
func (o *OmadaProvider) Name() string { return ProviderName }

// Capabilities lists the supported operations for this provider.
func (o *OmadaProvider) Capabilities() []string {
	return []string{"info", "import", "check", "inventory", providers.NetworkMapCapability, providers.ClientLocationCapability, providers.PerformanceCapability}
}

// PublicInfo reports that the controller metadata endpoint needs only a host.
func (o *OmadaProvider) PublicInfo() bool { return true }

// Info returns basic controller information without requiring authentication.
func (o *OmadaProvider) Info(ctx context.Context, opts providers.ImportOptions) (*providers.ProviderInfo, error) {
	client, err := newProviderClient(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("connecting to omada controller: %w", err)
	}
	info := client.Info()
	return &providers.ProviderInfo{
		Configured: info.Configured,
		Provider:   "omada",
		Host:       opts.Host,
		Version:    info.ControllerVer,
		Extra: map[string]string{
			"api_version": info.APIVer,
			"omada_cid":   info.OmadaCID,
		},
	}, nil
}

// ImportSpec imports networks, policies, and clients from the Omada controller and returns a generated intent spec.
func (o *OmadaProvider) ImportSpec(ctx context.Context, opts providers.ImportOptions) (*providers.ImportResult, error) {
	result, err := omadabackend.ImportSpec(ctx, opts.Host, opts.ClientID, opts.ClientSecret, opts.Site, opts.Debug, opts.SkipTLSVerify, opts.CACertPath, opts.Logger)
	if err != nil {
		return nil, err
	}
	return &providers.ImportResult{
		Spec: result.Spec,
		ProviderInfo: providers.ProviderInfo{
			Provider: "omada",
			Host:     opts.Host,
			Version:  result.ControllerVersion,
		},
		NetworkCount: result.NetworkCount,
		PolicyCount:  result.ACLRuleCount,
		ClientCount:  result.ClientCount,
		Warnings:     result.Warnings,
	}, nil
}

// Check imports a spec from the controller and runs an audit against it.
func (o *OmadaProvider) Check(ctx context.Context, opts providers.ImportOptions) (*providers.AuditResult, error) {
	imported, err := o.ImportSpec(ctx, opts)
	if err != nil {
		return nil, err
	}
	engine := audit.NewEngine(imported.Spec)
	if opts.Connection.ProfileName() != "default" {
		engine.ControllerOptions = map[string]providers.ImportOptions{"omada": opts}
	}
	// Forward the TLS options so the audit-engine-backed assertions that talk
	// to the controller (acl_check, nat_check) honor the same
	// --skip-tls-verify / --ca-cert the import used. The import path and the
	// direct provider calls already respect them; the engine-backed path
	// builds its own client from the engine's fields.
	engine.SkipTLSVerify = opts.SkipTLSVerify
	engine.CACertPath = opts.CACertPath
	report, err := engine.Run(ctx)
	if err != nil {
		return nil, fmt.Errorf("audit failed: %w", err)
	}
	return &providers.AuditResult{
		Report:   report,
		Warnings: imported.Warnings,
	}, nil
}

// Inventory returns the site's point-in-time observation: device inventory,
// LAN networks with their gateway bindings, both ACL scopes and their rule
// counts, and the active client count. It is read-only and never mutates.
func (o *OmadaProvider) Inventory(ctx context.Context, opts providers.ImportOptions) (*providers.ProviderInventory, error) {
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer client.EndSession(ctx)

	snap, err := client.FetchInventory(ctx, site.EffectiveID())
	if err != nil {
		return nil, err
	}
	return &providers.ProviderInventory{
		Site:        site.Name,
		Human:       omadabackend.RenderInventory(snap, site.Name),
		Inventory:   omadabackend.BuildSpecInventory(snap),
		ClientCount: len(snap.Clients),
		Warnings:    snap.Warnings,
	}, nil
}

// openACLSite opens a read session and resolves the configured site. On success the caller owns logout.
func openACLSite(ctx context.Context, opts providers.ImportOptions) (*omadabackend.Client, omadabackend.Site, error) {
	client, err := newProviderClient(ctx, opts)
	if err != nil {
		return nil, omadabackend.Site{}, fmt.Errorf("connecting to omada controller: %w", err)
	}
	if err := client.Login(ctx, opts.ClientID, opts.ClientSecret); err != nil {
		return nil, omadabackend.Site{}, err
	}
	sites, err := client.GetSites(ctx)
	var site omadabackend.Site
	if err == nil {
		site, err = omadabackend.SelectSite(sites, opts.Site)
	}
	if err != nil {
		client.EndSession(ctx) // best-effort cleanup; the site error is what the caller needs
		return nil, site, err
	}
	return client, site, nil
}

func (o *OmadaProvider) ObserveACLs(ctx context.Context, opts providers.ImportOptions, _ []intent.Network) (providers.ACLObservation, error) {
	var observed providers.ACLObservation
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return observed, err
	}
	defer client.EndSession(ctx)
	for _, scope := range []omadabackend.ACLType{omadabackend.ACLTypeGateway, omadabackend.ACLTypeSwitch} {
		list, err := client.FetchACLs(ctx, site.EffectiveID(), scope)
		label := scope.Scope()
		if err != nil {
			observed.UnknownScopes = append(observed.UnknownScopes, label)
			continue
		}
		for _, r := range list.Rules {
			name := omadabackend.SanitizeName(r.Name)
			if name == "" && r.Name != "" {
				name = r.Name
			}
			observed.Rules = append(observed.Rules, providers.ObservedACL{Name: name, Scope: label})
		}
	}
	return observed, nil
}

// ObserveWLANSchedule reads the RF planning schedule and the newest
// optimization history row (any trigger mode) from the controller.
// ControllerNow is the Date header of the last response, so schedule math
// runs in the controller's own wall clock and local clock drift cancels.
func (o *OmadaProvider) ObserveWLANSchedule(ctx context.Context, opts providers.ImportOptions) (providers.WLANScheduleObservation, error) {
	var observed providers.WLANScheduleObservation
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return observed, err
	}
	defer client.EndSession(ctx)
	planning, err := client.GetRFPlanning(ctx, site.EffectiveID())
	if err != nil {
		return observed, fmt.Errorf("reading rf planning: %w", err)
	}
	runs, err := client.ListWLANOptimizationHistory(ctx, site.EffectiveID())
	if err != nil {
		return observed, fmt.Errorf("reading optimization history: %w", err)
	}
	observed.ScheduleEnabled = planning.ScheduleEnable
	observed.TimingType = planning.Occurrence.TimingType
	observed.OccurrenceHour = planning.Occurrence.Hour
	observed.OccurrenceMinute = planning.Occurrence.Minute
	var newest *omadabackend.WLANOptimizationRun
	for i := range runs {
		if newest == nil || runs[i].Time > newest.Time {
			newest = &runs[i]
		}
	}
	if newest != nil {
		observed.LastRunTime = time.UnixMilli(newest.Time).UTC()
		observed.LastRunAPCount = newest.APCount
		observed.LastRunMessageType = newest.MessageType
		observed.LastRunReason = omadabackend.WLANOptimizationStatus(newest.MessageType)
	}
	observed.ControllerNow = client.ControllerNow()
	return observed, nil
}

// CheckACL verifies that an ACL policy is enforced (or not) on the Omada controller.
func (o *OmadaProvider) CheckACL(ctx context.Context, req providers.ACLCheckRequest, opts providers.ImportOptions) (*models.CheckResult, error) {
	result := models.NewCheckResult("omada", "acl_check", "omada", req.PolicyName)

	client, err := newProviderClient(ctx, opts)
	if err != nil {
		result.Status = models.StatusError
		result.Summary = fmt.Sprintf("failed to connect to Omada: %v", err)
		result.Finish()
		return result, nil
	}
	if err := client.Login(ctx, opts.ClientID, opts.ClientSecret); err != nil {
		result.Status = models.StatusError
		result.Summary = fmt.Sprintf("Omada token mint failed: %v", err)
		result.Finish()
		return result, nil
	}
	defer client.EndSession(ctx)

	// The ACL endpoints address the site by its ID, not its display name —
	// resolve the configured site name first.
	sites, err := client.GetSites(ctx)
	if err != nil {
		result.Status = models.StatusError
		result.Summary = fmt.Sprintf("failed to fetch sites: %v", err)
		result.Finish()
		return result, nil
	}
	site, err := omadabackend.SelectSite(sites, opts.Site)
	if err != nil {
		result.Status = models.StatusError
		result.Summary = err.Error()
		result.Finish()
		return result, nil
	}
	siteID := site.EffectiveID()

	// Fetch both ACL scopes. The Open API has no scope enable/disable
	// flag. The list establishes controller configuration only.
	swList, swErr := client.FetchACLs(ctx, siteID, omadabackend.ACLTypeSwitch)
	gwList, gwErr := client.FetchACLs(ctx, siteID, omadabackend.ACLTypeGateway)
	if swErr != nil {
		result.Status = models.StatusError
		result.Summary = fmt.Sprintf("failed to fetch switch ACL rules: %v", swErr)
		result.Finish()
		return result, nil
	}
	allRules := append(swList.Rules, gwList.Rules...)

	if nets, nerr := client.GetNetworks(ctx, siteID); nerr == nil {
		omadabackend.ResolveRules(allRules, nets)
	}

	// A failed gateway ACL fetch leaves the negative verdicts incomplete: a
	// gateway-scoped rule we could not enumerate would flip them. Surface the
	// error and downgrade instead of failing on partial evidence.
	if gwErr != nil {
		result.Evidence = append(result.Evidence,
			fmt.Sprintf("gateway ACL rules could not be fetched: %v — verdict covers switch ACLs only", gwErr))
	}

	// Match by policy (rule) name first — the spec keys acl_check off the
	// policy, which is the sanitized rule name — then fall back to
	// from/to/action matching for hand-written specs.
	match := lookupACLMatch(allRules, req)
	rulesJSON, _ := json.Marshal(allRules)
	result.Evidence = append(result.Evidence, string(rulesJSON))
	result.Observed["rule_count"] = len(allRules)
	if match != nil {
		match.Scope = match.Rule.Type.Scope()
		result.Observed["scope"] = match.Scope
	}
	result.Expected["policy"] = req.PolicyName
	result.Expected["expect"] = "enforced"

	switch {
	case req.ExpectEnforced && match != nil:
		result.Status = models.StatusPass
		result.Summary = fmt.Sprintf("ACL policy %q is enforced in Omada", req.PolicyName)
	case req.ExpectEnforced && match == nil:
		result.Status = models.StatusFail
		result.Summary = fmt.Sprintf("ACL policy %q is NOT enforced in Omada", req.PolicyName)
		result.Violations = append(result.Violations,
			fmt.Sprintf("no matching ACL rule found for policy %q (%s → %s %s)", req.PolicyName, req.From, req.To, req.Action))
	case !req.ExpectEnforced && match == nil:
		result.Status = models.StatusPass
		result.Summary = fmt.Sprintf("ACL policy %q is correctly not enforced", req.PolicyName)
	default:
		result.Status = models.StatusFail
		result.Summary = fmt.Sprintf("ACL policy %q is enforced but expected not_enforced", req.PolicyName)
	}

	// A negative verdict is only trustworthy when every ACL scope responded:
	// a gateway-scoped rule that could not be fetched would flip it.
	if gwErr != nil && result.Status == models.StatusFail && req.ExpectBidirectional == nil {
		result.Status = models.StatusWarn
		result.Summary += " (gateway ACLs unverified — check the controller for gateway-scoped rules)"
	}

	var bidirectional *bool
	if match != nil && match.Rule.Type == omadabackend.ACLTypeSwitch {
		result.Observed["applied_state"] = omadabackend.SwitchACLAppliedStateHint
		bidirectional = match.Rule.BiDirectional
		if bidirectional != nil {
			result.Observed["bi_directional"] = *bidirectional
		}
	}
	if req.ExpectBidirectional != nil {
		result.Expected["bi_directional"] = *req.ExpectBidirectional
		if result.Status == models.StatusPass {
			switch {
			case bidirectional == nil:
				result.Status = models.StatusWarn
				result.Summary = "switch ACL bidirectional setting was unavailable in controller readback"
			case *bidirectional != *req.ExpectBidirectional:
				result.Status = models.StatusFail
				result.Summary = "controller switch ACL bidirectional setting differs from the expectation"
			default:
				result.Status = models.StatusWarn
				result.Summary = "controller switch ACL bidirectional setting matches; " + omadabackend.SwitchACLAppliedStateHint
			}
		}
	}

	result.Finish()
	return result, nil
}

// NatCheck reads the site's NAT posture and evaluates it against the
// expected value. Omada exposes no outbound NAT mode — only managed-gateway
// presence and rule counts — so only the "present" expectation is
// definitive; mode expectations are reported as warn (observe the opnsense
// posture instead).
func (o *OmadaProvider) NatCheck(ctx context.Context, req providers.NatCheckRequest, opts providers.ImportOptions) (*models.CheckResult, error) {
	result := models.NewCheckResult("omada", "nat_check", "omada", req.ExpectMode)
	result.Expected["nat_mode"] = req.ExpectMode

	client, err := newProviderClient(ctx, opts)
	if err != nil {
		return natCheckResult(result, "failed to connect to Omada: %v", err), nil
	}
	if err := client.Login(ctx, opts.ClientID, opts.ClientSecret); err != nil {
		return natCheckResult(result, "Omada token mint failed: %v", err), nil
	}
	defer client.EndSession(ctx)

	sites, err := client.GetSites(ctx)
	if err != nil {
		return natCheckResult(result, "failed to fetch sites: %v", err), nil
	}
	site, err := omadabackend.SelectSite(sites, opts.Site)
	if err != nil {
		return natCheckResult(result, "%v", err), nil
	}
	siteID := site.EffectiveID()

	devices, err := client.GetDevices(ctx, siteID)
	if err != nil {
		return natCheckResult(result, "fetching devices: %v", err), nil
	}
	pfs, err := client.GetPortForwardings(ctx, siteID)
	if err != nil {
		return natCheckResult(result, "fetching port-forwarding rules: %v", err), nil
	}
	o2o, err := client.GetOneToOneNAT(ctx, siteID)
	if err != nil {
		return natCheckResult(result, "fetching one-to-one NAT rules: %v", err), nil
	}
	result.Finish()

	var hasGateway bool
	for _, d := range devices {
		if d.IsGateway() {
			hasGateway = true
			break
		}
	}
	result.Observed["managed_gateway"] = hasGateway
	result.Observed["site"] = site.Name
	result.Observed["port_forward_rules"] = len(pfs)
	result.Observed["one_to_one_rules"] = len(o2o)

	switch {
	case hasGateway && req.ExpectMode == "present":
		result.Status = models.StatusPass
		result.Summary = fmt.Sprintf("managed gateway present in site %s (port forward rules: %d, one-to-one rules: %d)", site.Name, len(pfs), len(o2o))
	case !hasGateway && req.ExpectMode == "present":
		result.Status = models.StatusFail
		result.Violations = append(result.Violations, "no managed gateway device in site; outbound NAT mode cannot be assessed")
		result.Summary = fmt.Sprintf("no managed gateway in site %s", site.Name)
	case !hasGateway:
		result.Status = models.StatusWarn
		result.Summary = fmt.Sprintf("no managed gateway in site %s — expect %q is not evaluable for Omada; observe the opnsense posture instead", site.Name, req.ExpectMode)
	default:
		result.Status = models.StatusWarn
		result.Summary = fmt.Sprintf("Omada site %s has a managed gateway; expect %q refers to an outbound NAT mode that Omada does not expose — use provider: opnsense for mode checks", site.Name, req.ExpectMode)
	}
	return result, nil
}

// natCheckResult finishes a failed NatCheck read with a StatusError and the
// given formatted summary.
func natCheckResult(result *models.CheckResult, format string, args ...any) *models.CheckResult {
	result.Status = models.StatusError
	result.Summary = fmt.Sprintf(format, args...)
	result.Finish()
	return result
}

// aclCheckMatch identifies the rule a policy refers to and the scope that
// rule lives in.
type aclCheckMatch struct {
	Rule      omadabackend.ACLRule
	Scope     string // "gateway" | "switch"
	MatchedBy string // "name" | "endpoints"
}

// lookupACLMatch finds the active rule implementing the requested policy.
// The rule name (sanitized) is a candidate identity: when the request
// declares endpoints, the name-matching rule's endpoints must cover them
// before it can report an enforced verdict — a same-named rule covering
// different endpoints never satisfies the check (#186). Endpoint-only
// matching remains the path for freely named policies.
func lookupACLMatch(rules []omadabackend.ACLRule, req providers.ACLCheckRequest) *aclCheckMatch {
	for i := range rules {
		r := rules[i]
		if !r.Status || (req.ExpectBidirectional != nil && r.Type != omadabackend.ACLTypeSwitch) {
			continue
		}
		if !strings.EqualFold(omadabackend.SanitizeName(r.Name), req.PolicyName) {
			continue
		}
		// When the request declares endpoints, a fully resolvable rule must
		// cover them: a same-named rule protecting different endpoints
		// never satisfies the check (#186). An unresolvable endpoint cannot
		// be verified either way, so the name still decides.
		if req.From != "" || req.To != "" {
			if r.SourceName != "" && r.DestName != "" && !omadabackend.RuleMatchesNames(r, req.From, req.To) {
				continue
			}
		}
		if r.Policy.MatchesAction(req.Action) {
			return &aclCheckMatch{Rule: r, MatchedBy: "name"}
		}
	}
	if req.ExpectBidirectional != nil {
		return nil
	}
	for i := range rules {
		r := rules[i]
		if !r.Status {
			continue
		}
		if omadabackend.RuleMatchesNames(r, req.From, req.To) && r.Policy.MatchesAction(req.Action) {
			return &aclCheckMatch{Rule: r, MatchedBy: "endpoints"}
		}
	}
	return nil
}

var _ providers.Provider = (*OmadaProvider)(nil)
var _ providers.ACLApplier = (*OmadaProvider)(nil)
var _ providers.InventoryProvider = (*OmadaProvider)(nil)
var _ providers.NatChecker = (*OmadaProvider)(nil)

func init() {
	_ = providers.Register(&OmadaProvider{})
}

// ApplyACL ensures a rule of the requested scope exists covering every
// from→to network pair with the requested action and protocol set. It is
// idempotent: a same-action, status-on rule of the same scope that already
// covers the request with an equal normalized protocol set yields outcome
// "unchanged" without a write, and a covering status-off rule is enabled.
// A covering rule with a different action is refused as a conflict with a
// pointer at the plan tool. Dry-run previews the planned change and never
// mutates. Before/after evidence is the controller's rule list of the
// requested scope, as JSON.
func (o *OmadaProvider) ApplyACL(ctx context.Context, req providers.ACLApplyRequest, opts providers.ImportOptions) (*providers.ACLApplyResult, error) {
	if len(req.From) == 0 {
		return nil, fmt.Errorf("apply ACL: from is required")
	}
	if len(req.To) == 0 {
		return nil, fmt.Errorf("apply ACL: to is required")
	}
	policy, ok := omadabackend.PolicyFromAction(req.Action)
	if !ok {
		return nil, fmt.Errorf("apply ACL: action must be 'allow' or 'deny', got %q", req.Action)
	}
	scopeType, ok := omadabackend.ScopeFromLabel(req.Scope)
	if !ok {
		return nil, fmt.Errorf("apply ACL: scope %q is not supported; use 'switch' or 'gateway'", req.Scope)
	}

	client, err := newProviderClient(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("connecting to omada controller: %w", err)
	}
	if err := client.Login(ctx, opts.ClientID, opts.ClientSecret); err != nil {
		return nil, err
	}
	defer client.EndSession(ctx)

	sites, err := client.GetSites(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching sites: %w", err)
	}
	site, err := omadabackend.SelectSite(sites, opts.Site)
	if err != nil {
		return nil, err
	}
	siteID := site.EffectiveID()

	nets, err := client.GetNetworks(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("fetching networks: %w", err)
	}
	srcs, err := networksByName(nets, req.From)
	if err != nil {
		return nil, err
	}
	dsts, err := networksByName(nets, req.To)
	if err != nil {
		return nil, err
	}

	list, err := client.FetchACLs(ctx, siteID, scopeType)
	if err != nil {
		return nil, fmt.Errorf("fetching ACL rules: %w", err)
	}
	rules := list.Rules
	omadabackend.ResolveRules(rules, nets)

	outcome, rule, err := classifyApply(rules, srcs, dsts, req, policy, scopeType)
	if err != nil {
		return nil, err
	}

	ruleID := rule.ID
	if !req.DryRun && outcome != "unchanged" {
		if outcome == "created" {
			err = client.CreateACLRule(ctx, siteID, rule)
		} else {
			err = client.UpdateACLRule(ctx, siteID, rule.ID, rule)
		}
		if err != nil {
			return nil, err
		}
	}

	before, _ := json.Marshal(rules)
	after := string(before)
	if !req.DryRun && outcome != "unchanged" {
		refreshedList, err := client.FetchACLs(ctx, siteID, scopeType)
		if err != nil {
			return nil, fmt.Errorf("refetching ACL rules after %s: %w", outcome, err)
		}
		refreshed := refreshedList.Rules
		afterJSON, _ := json.Marshal(refreshed)
		after = string(afterJSON)
		if outcome == "created" {
			ruleID = ""
			omadabackend.ResolveRules(refreshed, nets)
			for i := range refreshed {
				if refreshed[i].Policy.MatchesAction(req.Action) &&
					omadabackend.ProtocolsEqual(refreshed[i].Protocols, req.Protocols) &&
					omadabackend.RuleCovers(refreshed[i], srcs, dsts) {
					ruleID = refreshed[i].ID
					break
				}
			}
		}
	}

	return &providers.ACLApplyResult{
		DryRun:       req.DryRun,
		Outcome:      outcome,
		RuleID:       ruleID,
		RuleName:     rule.Name,
		Scope:        scopeType.Scope(),
		FromCIDRs:    networkList(srcs, func(n omadabackend.Network) string { return n.CIDR() }),
		ToCIDRs:      networkList(dsts, func(n omadabackend.Network) string { return n.CIDR() }),
		FromGateways: networkList(srcs, func(n omadabackend.Network) string { return n.Gateway() }),
		ToGateways:   networkList(dsts, func(n omadabackend.Network) string { return n.Gateway() }),
		Before:       string(before),
		After:        after,
	}, nil
}

// classifyApply decides the outcome for a cover-based apply over one scope:
// a covering rule with a different action is a conflict; a covering
// same-action rule is "unchanged" when on and "enabled" when off; otherwise
// a new rule is created.
func classifyApply(rules []omadabackend.ACLRule, srcs, dsts []omadabackend.Network, req providers.ACLApplyRequest, policy omadabackend.ACLPolicy, scopeType omadabackend.ACLType) (string, omadabackend.ACLRule, error) {
	var toEnable *omadabackend.ACLRule
	for i := range rules {
		r := rules[i]
		if !omadabackend.RuleCovers(r, srcs, dsts) || !omadabackend.ProtocolsEqual(r.Protocols, req.Protocols) {
			continue
		}
		if !r.Policy.MatchesAction(req.Action) {
			return "", omadabackend.ACLRule{}, fmt.Errorf(
				"conflicting ACL rule %q already covers %s -> %s with policy %q; use the omada_plan tool to reconcile",
				r.Name, joinNames(srcs), joinNames(dsts), r.Policy.String())
		}
		if r.Status {
			return "unchanged", r, nil
		}
		if toEnable == nil {
			toEnable = &rules[i]
		}
	}
	if toEnable != nil {
		r := *toEnable
		r.Status = true
		return "enabled", r, nil
	}

	rule := omadabackend.ACLRule{
		Name:       aclRuleName(req),
		Type:       scopeType,
		Status:     true,
		Policy:     policy,
		Protocols:  omadabackend.NormalizeProtocols(req.Protocols),
		SourceType: omadabackend.EndpointNetwork,
		SourceIDs:  idList(srcs),
		SourceName: joinNames(srcs),
		DestType:   omadabackend.EndpointNetwork,
		DestIDs:    idList(dsts),
		DestName:   joinNames(dsts),
	}
	if scopeType == omadabackend.ACLTypeGateway {
		// Gateway rules declare their path; the from→to pair is always LAN.
		rule.Direction = omadabackend.ACLDirection{LANToLAN: true}
	}
	return "created", rule, nil
}

// joinNames renders a network set as a comma-joined name list.
func joinNames(nets []omadabackend.Network) string {
	names := make([]string, len(nets))
	for i, n := range nets {
		names[i] = n.Name
	}
	return strings.Join(names, ",")
}

// idList collects the network IDs in order.
func idList(nets []omadabackend.Network) []string {
	ids := make([]string, len(nets))
	for i, n := range nets {
		ids[i] = n.ID
	}
	return ids
}

// networkList collects one network attribute per network in request
// order. An empty value is kept in place (as "") so callers can pair the
// slice positionally with the requested endpoint names; a network without
// a gateway subnet simply yields an empty pair.
func networkList(nets []omadabackend.Network, value func(omadabackend.Network) string) []string {
	out := make([]string, len(nets))
	for i, n := range nets {
		out[i] = value(n)
	}
	return out
}

// aclRuleName derives a rule name from the request, defaulting to a
// deterministic from-to-action pattern over the full endpoint sets.
func aclRuleName(req providers.ACLApplyRequest) string {
	if req.PolicyName != "" {
		return req.PolicyName
	}
	return fmt.Sprintf("%s-%s-%s",
		strings.ToLower(strings.Join(req.From, "-")),
		strings.ToLower(strings.Join(req.To, "-")),
		req.Action)
}

// networksByName resolves every requested network name case-insensitively,
// listing the available names in the error for agents.
func networksByName(nets []omadabackend.Network, names []string) ([]omadabackend.Network, error) {
	out := make([]omadabackend.Network, 0, len(names))
	for _, name := range names {
		n, err := networkByName(nets, name)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// networkByName resolves a network name case-insensitively, listing the
// available names in the error for agents.
func networkByName(nets []omadabackend.Network, name string) (omadabackend.Network, error) {
	if n, ok := omadabackend.FindNetwork(nets, name); ok {
		return n, nil
	}
	names := make([]string, 0, len(nets))
	for _, n := range nets {
		names = append(names, n.Name)
	}
	sort.Strings(names)
	return omadabackend.Network{}, fmt.Errorf("no network named %q; available: %s", name, strings.Join(names, ", "))
}

// NatWriteSurface describes the published API and the device evidence Nyx requires for writes.
func NatWriteSurface() string {
	return "the Omada 6.3 hardware-controller Open API publishes port-forward and one-to-one NAT writes. Port-forwarding writes are verified on 6.3 hardware controllers (ER7206). One-to-one NAT writes require separate hardware verification and are refused."
}

// validateOmadaNatRequest checks the request shape shared with the
// OPNsense mutation surface: known operation, known action, and a rule
// UUID where the action requires one.
func validateOmadaNatRequest(req providers.NatApplyRequest) error {
	switch req.Operation {
	case "port_forward", "one_to_one":
	default:
		return fmt.Errorf("operation must be one of port_forward, one_to_one; got %q (Omada has no source_nat collection)", req.Operation)
	}
	action := req.Action
	if action == "" {
		action = "create"
	}
	switch action {
	case "create", "update", "delete":
	case "toggle":
		if req.Operation != "port_forward" {
			return fmt.Errorf("toggle is only supported for port_forward, not %q", req.Operation)
		}
	default:
		return fmt.Errorf("action must be one of create, update, delete, toggle; got %q", req.Action)
	}
	if action != "create" && req.RuleUUID == "" {
		return fmt.Errorf("rule_uuid is required for action %q", action)
	}
	return nil
}

// PlanNat compares the request with the selected site's current rules.
func (o *OmadaProvider) PlanNat(ctx context.Context, req providers.NatApplyRequest, opts providers.ImportOptions) (*providers.NatPlan, error) {
	if err := validateOmadaNatRequest(req); err != nil {
		return nil, err
	}
	// One-to-one NAT writes are not verified — refuse with evidence.
	if req.Operation == "one_to_one" {
		return o.planOneToOneNatRefused(ctx, req, opts)
	}
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer client.EndSession(ctx)
	// Port-forwarding: verified on 6.3 hardware controllers.
	plan := &providers.NatPlan{
		Provider:  "omada",
		DryRun:    true,
		Outcome:   planOutcome(req.Action),
		Endpoints: []string{omadaNatWritePath(req.Operation, req.Action)},
	}
	rows, err := client.GetPortForwardings(ctx, site.EffectiveID())
	if err != nil {
		return nil, fmt.Errorf("reading port-forwarding rules: %w", err)
	}
	comparison := considerPortForwardingCandidates(req, rows)
	data, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	plan.Comparison = &comparison
	plan.Before = string(data)
	return plan, nil
}

// planOneToOneNatRefused returns a refusal plan for one-to-one NAT with evidence.
func (o *OmadaProvider) planOneToOneNatRefused(ctx context.Context, req providers.NatApplyRequest, opts providers.ImportOptions) (*providers.NatPlan, error) {
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer client.EndSession(ctx)
	rows, err := client.GetOneToOneNAT(ctx, site.EffectiveID())
	if err != nil {
		return nil, fmt.Errorf("reading one-to-one NAT rules: %w", err)
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return nil, err
	}
	comparison := considerOneToOneCandidates(req, rows)
	return &providers.NatPlan{
		Provider:   "omada",
		DryRun:     true,
		Outcome:    "refused",
		Comparison: &comparison,
		Endpoints:  []string{omadaNatReadPath(req.Operation)},
		Before:     string(data),
		Warnings:   []string{"one-to-one NAT write support requires separate hardware verification; port-forwarding is verified on 6.3 controllers"},
	}, nil
}

// considerPortForwardingCandidates builds a comparison by scanning port-forwarding rules.
func considerPortForwardingCandidates(req providers.NatApplyRequest, rows []omadabackend.PortForwarding) providers.NatComparison {
	comparison := newNATComparison(req)
	for _, r := range rows {
		considerCandidate(&comparison, req, r.ID, r.Name, r.DMZ || portsMayOverlap(req.Spec.Port, r.ExternalPort) && protocolsMayOverlap(req.Spec.Protocol, r.Protocol))
	}
	return comparison
}

// considerOneToOneCandidates builds a comparison by scanning one-to-one NAT rules.
func considerOneToOneCandidates(req providers.NatApplyRequest, rows []omadabackend.OneToOneNAT) providers.NatComparison {
	comparison := newNATComparison(req)
	for _, r := range rows {
		considerCandidate(&comparison, req, r.ID, r.Name, req.Spec.Target == r.InternalIP && req.Spec.Target != "" || req.Spec.Destination == r.ExternalIP && req.Spec.Destination != "")
	}
	return comparison
}

// planOutcome maps an action to the plan outcome verb.
func planOutcome(action string) string {
	if action == "" {
		action = "create"
	}
	return "would_" + action
}

// omadaNatWritePath returns the write endpoint for an action.
func omadaNatWritePath(operation, action string) string {
	base := omadaNatReadPath(operation)
	if action == "" {
		action = "create"
	}
	if action == "create" {
		return base
	}
	return base + "/{ruleId}"
}

// ApplyNat performs an Omada NAT mutation when the operation is verified.
// Port-forwarding writes are verified on 6.3 hardware controllers; one-to-one NAT
// writes require separate verification and are refused.
func (o *OmadaProvider) ApplyNat(ctx context.Context, req providers.NatApplyRequest, opts providers.ImportOptions) (*providers.NatApplyResult, error) {
	if err := validateOmadaNatRequest(req); err != nil {
		return nil, err
	}
	// One-to-one NAT writes are not verified — refuse with evidence.
	if req.Operation == "one_to_one" {
		plan, err := o.planOneToOneNatRefused(ctx, req, opts)
		if err != nil {
			return nil, err
		}
		return &providers.NatApplyResult{
			Provider:   plan.Provider,
			DryRun:     req.DryRun,
			Outcome:    "refused",
			Comparison: plan.Comparison,
			Endpoints:  plan.Endpoints,
			Before:     plan.Before,
			After:      plan.Before,
			Warnings:   plan.Warnings,
		}, nil
	}
	// Port-forwarding: verified on 6.3 hardware controllers.
	client, site, err := openACLSite(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer client.EndSession(ctx)
	siteID := site.EffectiveID()
	// Read current rules for Before evidence.
	beforeRules, err := client.GetPortForwardings(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("reading port-forwarding rules: %w", err)
	}
	before := marshalNatRules(beforeRules)
	if req.DryRun {
		comparison := considerPortForwardingCandidates(req, beforeRules)
		return &providers.NatApplyResult{
			Provider:   "omada",
			DryRun:     true,
			Outcome:    planOutcome(req.Action),
			Comparison: &comparison,
			Endpoints:  []string{omadaNatWritePath(req.Operation, req.Action)},
			Before:     before,
			After:      before,
		}, nil
	}
	// Real apply: perform the mutation.
	action := req.Action
	if action == "" {
		action = "create"
	}
	var outcome, ruleID string
	var endpoints []string
	switch action {
	case "create":
		// Fetch WAN ports for the binding.
		wanPorts, err := client.GetWANPorts(ctx, siteID)
		if err != nil {
			return nil, fmt.Errorf("fetching WAN ports: %w", err)
		}
		// Build the rule from the spec.
		rule := omadabackend.PortForwarding{
			Name:         req.Spec.Label,
			Enabled:      true,
			ExternalPort: req.Spec.Port,
			ForwardIP:    req.Spec.Target,
			ForwardPort:  req.Spec.LocalPort,
			Protocol:     req.Spec.Protocol,
			PortForwardWAN: omadabackend.PortForwardWAN{
				Interfaces: wanPorts,
			},
		}
		if rule.Name == "" {
			rule.Name = fmt.Sprintf("nyx-%s-%s", req.Spec.Port, req.Spec.Target)
		}
		// Check for name collision before creating.
		for _, existing := range beforeRules {
			if existing.Name == rule.Name {
				return nil, fmt.Errorf("rule with name %q already exists (ID: %s); use action=update to modify it", rule.Name, existing.ID)
			}
		}
		ruleID, err = client.CreatePortForwarding(ctx, siteID, rule)
		if err != nil {
			return nil, fmt.Errorf("creating port-forwarding rule: %w", err)
		}
		outcome = "created"
		endpoints = []string{"/sites/{siteId}/nat/port-forwardings"}
	case "update":
		// Fetch the existing rule to preserve fields not in the spec.
		rules, err := client.GetPortForwardings(ctx, siteID)
		if err != nil {
			return nil, fmt.Errorf("reading rules for update: %w", err)
		}
		var existing *omadabackend.PortForwarding
		for i := range rules {
			if rules[i].ID == req.RuleUUID {
				existing = &rules[i]
				break
			}
		}
		if existing == nil {
			return nil, fmt.Errorf("rule %q not found", req.RuleUUID)
		}
		// Apply the spec updates.
		if req.Spec.Port != "" {
			existing.ExternalPort = req.Spec.Port
		}
		if req.Spec.Target != "" {
			existing.ForwardIP = req.Spec.Target
		}
		if req.Spec.LocalPort != "" {
			existing.ForwardPort = req.Spec.LocalPort
		}
		if req.Spec.Protocol != "" {
			existing.Protocol = req.Spec.Protocol
		}
		if err := client.UpdatePortForwarding(ctx, siteID, req.RuleUUID, *existing); err != nil {
			return nil, fmt.Errorf("updating port-forwarding rule: %w", err)
		}
		outcome = "updated"
		ruleID = req.RuleUUID
		endpoints = []string{fmt.Sprintf("/sites/{siteId}/nat/port-forwardings/%s", req.RuleUUID)}
	case "delete":
		if err := client.DeletePortForwarding(ctx, siteID, req.RuleUUID); err != nil {
			return nil, fmt.Errorf("deleting port-forwarding rule: %w", err)
		}
		outcome = "deleted"
		ruleID = req.RuleUUID
		endpoints = []string{fmt.Sprintf("/sites/{siteId}/nat/port-forwardings/%s", req.RuleUUID)}
	case "toggle":
		// Fetch the existing rule, flip its Enabled status, and update.
		var existing *omadabackend.PortForwarding
		for i := range beforeRules {
			if beforeRules[i].ID == req.RuleUUID {
				existing = &beforeRules[i]
				break
			}
		}
		if existing == nil {
			return nil, fmt.Errorf("rule %q not found", req.RuleUUID)
		}
		existing.Enabled = !existing.Enabled
		if err := client.UpdatePortForwarding(ctx, siteID, req.RuleUUID, *existing); err != nil {
			return nil, fmt.Errorf("toggling port-forwarding rule: %w", err)
		}
		outcome = "toggled"
		ruleID = req.RuleUUID
		endpoints = []string{fmt.Sprintf("/sites/{siteId}/nat/port-forwardings/%s", req.RuleUUID)}
	default:
		return nil, fmt.Errorf("unsupported action %q", action)
	}
	// Read back for After evidence.
	afterRules, err := client.GetPortForwardings(ctx, siteID)
	if err != nil {
		return nil, fmt.Errorf("refetching rules after %s: %w", outcome, err)
	}
	after := marshalNatRules(afterRules)
	return &providers.NatApplyResult{
		Provider:  "omada",
		DryRun:    false,
		Outcome:   outcome,
		RuleUUID:  ruleID,
		Endpoints: endpoints,
		Before:    before,
		After:     after,
	}, nil
}

// marshalNatRules marshals a NAT rule list to JSON for Before/After evidence.
// Returns a sentinel on marshal failure so the error is visible in evidence.
func marshalNatRules(rules interface{}) string {
	data, err := json.Marshal(rules)
	if err != nil {
		return "[marshal-error]"
	}
	return string(data)
}

// omadaNatReadPath is the read endpoint a plan/apply surfaces as its
// evidence path.
func omadaNatReadPath(operation string) string {
	switch operation {
	case "port_forward":
		return "/sites/{siteId}/nat/port-forwardings"
	case "one_to_one":
		return "/sites/{siteId}/nat/one-to-one-nat"
	default:
		return "/sites/{siteId}/nat"
	}
}

// The Omada provider implements the NAT mutation surface with an honest
// HOLD: the interface exists so agents discover the refusal with
// evidence, not a missing tool.
var _ providers.NatMutationProvider = (*OmadaProvider)(nil)
