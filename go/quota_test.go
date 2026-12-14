package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// giftBalanceFixture is a balance answer with one live gift plan and one usable
// bucket, so the plan name is the only input that changes between cases.
func giftBalanceFixture(now int64, plan string) string {
	return fmt.Sprintf(`{"server_time":%d,"plans":[{"plan_id":"p1","user_plan_id":"u1","name":%q,"status":"active","starts_at":%d,"ends_at":%d}],"balances":[{"plan_id":"p1","user_plan_id":"u1","capabilities":["model:glm-5.3-flash"],"total_units":100,"used_units":25,"remaining_units":75,"expires_at":%d}]}`,
		now, plan, now-60, now+3600, now+3600)
}

func giftQuotaSender(body string) *fakeSender {
	return &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(body), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"plans":[]}`), nil
		default:
			return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected quota request %s", r.URL)
		}
	}}
}

// OMC renders a bucket as "<group> · <window>". An activation code is an
// identifier, not display text, so the window keeps the model and names the
// plan by its role instead.
func TestQuotaGiftWindowsHideOpaquePlanNames(t *testing.T) {
	cases := []struct {
		name   string
		plan   string
		window string
	}{
		{name: "human plan name is kept", plan: "ZCODE GLOBAL BUILD", window: "ZCODE GLOBAL BUILD · glm-5.3-flash"},
		{name: "activation code falls back to the gift role", plan: "act-20261105-316", window: "Gift · glm-5.3-flash"},
		{name: "uuid falls back to the gift role", plan: "3f2a6c1e-1234-4abc-9def-0123456789ab", window: "Gift · glm-5.3-flash"},
		{name: "hex id falls back to the gift role", plan: "8f7c2d1e6a4b9c0d", window: "Gift · glm-5.3-flash"},
		{name: "bare number falls back to the gift role", plan: "20261105", window: "Gift · glm-5.3-flash"},
	}
	now := time.Now().Unix()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(credential{Site: "zai", JWT: "fixture-jwt", Device: "fixture-device"})}, giftQuotaSender(giftBalanceFixture(now, c.plan)))
			if err != nil {
				t.Fatal(err)
			}
			if len(resp.Groups) != 1 || resp.Groups[0].DisplayName != "ZCode" || len(resp.Groups[0].Buckets) != 1 {
				t.Fatalf("groups = %+v", resp.Groups)
			}
			bucket := resp.Groups[0].Buckets[0]
			if bucket.Window != c.window {
				t.Errorf("window = %q, want %q", bucket.Window, c.window)
			}
			if bucket.RemainingFraction != 0.75 {
				t.Errorf("remainingFraction = %v, want 0.75", bucket.RemainingFraction)
			}
		})
	}
}

// The exact amounts lead the gift description because that line is the only
// place a host can read the counts: a bar alone cannot say how much is left.
func TestQuotaGiftDescriptionsLeadWithAmounts(t *testing.T) {
	cases := []struct {
		name string
		plan string
		want string
	}{
		{name: "human plan", plan: "ZCODE GLOBAL BUILD", want: "75 / 100 tokens left; Models: glm-5.3-flash"},
		{name: "opaque plan", plan: "act-20261105-316", want: "75 / 100 tokens left; Models: glm-5.3-flash"},
	}
	now := time.Now().Unix()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(credential{Site: "zai", JWT: "fixture-jwt", Device: "fixture-device"})}, giftQuotaSender(giftBalanceFixture(now, c.plan)))
			if err != nil {
				t.Fatal(err)
			}
			desc := resp.Groups[0].Buckets[0].Description
			if !strings.HasPrefix(desc, "75 / 100 tokens left") {
				t.Fatalf("description does not begin with the amount: %q", desc)
			}
			if desc != c.want {
				t.Errorf("description = %q, want %q", desc, c.want)
			}
		})
	}
}

func TestOpaquePlanName(t *testing.T) {
	cases := map[string]bool{
		"act-20261105-316":                     true,
		"plan_123456":                          true,
		"20261105":                             true,
		"8f7c2d1e6a4b9c0d":                     true,
		"3f2a6c1e-1234-4abc-9def-0123456789ab": true,
		"ZCODE GLOBAL BUILD":                   false,
		"Coding Pro":                           false,
		"Gift plans":                           false,
		"GLM-5.3-Flash":                        false,
		"":                                     false,
	}
	for name, want := range cases {
		if got := opaquePlanName(name); got != want {
			t.Errorf("opaquePlanName(%q) = %v, want %v", name, got, want)
		}
	}
}

// Every summary row needs its own stable key; a repeated "credits_left" hides
// one pool behind another. Percentage-only windows contribute reset counts, not
// invented token totals.
func TestQuotaSummaryKeysAreUniqueAndStable(t *testing.T) {
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/usage/quota/limit"):
			return jsonReply(fmt.Sprintf(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":20,"nextResetTime":%d},{"type":"TOKENS_LIMIT","unit":6,"number":1,"percentage":60},{"type":"TIME_LIMIT","unit":5,"number":1,"percentage":25}]}`, (now+3600)*1000)), nil
		case strings.Contains(r.URL, "customer-package-reset/list"):
			return jsonReply(`{"fiveHourResets":[{"recordId":1,"available":true,"expireTime":"2099-01-01 00:00:00"},{"available":false}],"weekResets":[{"recordId":1,"available":true,"expireTime":"2099-01-01 00:00:00"}]}`), nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(fixtureBalance(now)), nil
		case strings.Contains(r.URL, "billing/preview"):
			return jsonReply(`{"plans":[{"plan_id":"a"},{"plan_id":"b"}]}`), nil
		default:
			return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected quota request %s", r.URL)
		}
	}}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(credential{Site: "zai", Key: "fixture-key", JWT: "fixture-jwt", Device: "device", Plan: "Coding Pro", UID: "id"})}, sender)
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, m := range q.Summary {
		if m.Key == "" {
			t.Fatalf("summary metric %q has no key", m.Label)
		}
		if _, seen := values[m.Key]; seen {
			t.Fatalf("summary key %q is repeated", m.Key)
		}
		values[m.Key] = m.Value
	}
	for k, want := range map[string]float64{"five_hour_resets": 1, "weekly_resets": 1, "gift_tokens_remaining": 75, "pending_claims": 2} {
		if got, ok := values[k]; !ok || got != want {
			t.Errorf("summary %s = %v (present %v), want %v", k, got, ok, want)
		}
	}
	if len(q.Groups) != 1 {
		t.Fatalf("groups = %+v", q.Groups)
	}
	// The 5h and weekly buckets come from percentages; their descriptions must
	// not claim a token total.
	for _, b := range q.Groups[0].Buckets {
		if (b.Window == "5h" || b.Window == "Weekly") && strings.Contains(b.Description, "/") {
			t.Errorf("%s description invents an amount: %q", b.Window, b.Description)
		}
	}
}

// The same sanitising applies to the subscription label plans.go derives from a
// gift balance, not only to the bucket windows.
func TestActivePlanNameHidesOpaqueNames(t *testing.T) {
	now := time.Now().Unix()
	cases := []struct {
		name string
		plan string
		want string
	}{
		{name: "human plan name", plan: "ZCODE GLOBAL BUILD", want: "ZCODE GLOBAL BUILD"},
		{name: "activation code", plan: "act-20261105-316", want: "Gift"},
		{name: "empty plan name", plan: "", want: "Gift"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			balance := balanceData{Plans: []planInfo{{Name: c.plan, Status: "active", Starts: number{Value: float64(now - 60), Known: true}, Ends: number{Value: float64(now + 3600), Known: true}}}}
			if got := balance.activePlanName(); got != c.want {
				t.Errorf("activePlanName() = %q, want %q", got, c.want)
			}
		})
	}
}

func TestFormatAmountWritesGiftCounts(t *testing.T) {
	cases := map[float64]string{
		0:       "0",
		120:     "120",
		2000:    "2,000",
		1234567: "1,234,567",
		1234.5:  "1,234.5",
	}
	for value, want := range cases {
		if got := formatAmount(value); got != want {
			t.Errorf("formatAmount(%v) = %q, want %q", value, got, want)
		}
	}
}

func TestCreditQuotaWindowsUseExactRemainingCredits(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "/usage/quota/limit") {
			return jsonReply(`{"limits":[{"type":"CREDIT_LIMIT","unit":3,"number":5,"usage":12000,"currentValue":3329,"remaining":8670,"percentage":27,"nextResetTime":1796761297261},{"type":"CREDIT_LIMIT","unit":6,"number":1,"usage":60000,"currentValue":35256,"remaining":24743,"percentage":58,"nextResetTime":1797295579999}]}`), nil
		}
		return jsonReply(`{"fiveHourResets":[],"weekResets":[]}`), nil
	}}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if len(q.Groups) != 1 || len(q.Groups[0].Buckets) != 2 {
		t.Fatalf("missing credit windows: %+v", q.Groups)
	}
	for i, want := range []struct {
		name, desc string
		fraction   float64
	}{
		{"5h", "5h: 8,670 / 12,000 credits left", 8670.0 / 12000},
		{"Weekly", "Weekly: 24,743 / 60,000 credits left", 24743.0 / 60000},
	} {
		got := q.Groups[0].Buckets[i]
		if got.Window != want.name || got.Description != want.desc || got.RemainingFraction != want.fraction || got.ResetTime == "" {
			t.Fatalf("incorrect credit bucket: %+v", got)
		}
	}
}

// Regression (P1-3): team credentials backed by project tokens must never query
// personal reset-card status, and quotaFetch must not invoke resolveProjectToken
// because quota endpoints authenticate with Business/JWT rather than c.Key.
func TestQuotaFetchTeamProjectTokenSkipsPersonalResetsAndTokenRefresh(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/access_tokens"):
			t.Fatalf("quotaFetch must not refresh project access token: %s", r.URL)
		case strings.Contains(r.URL, "/coding-plan/reset/status"), strings.Contains(r.URL, "customer-package-reset/list"):
			t.Fatalf("team credential must not query personal reset cards: %s", r.URL)
		case strings.Contains(r.URL, "/usage/quota/limit"):
			if !strings.Contains(r.URL, "type=2") || r.Headers.Get("Authorization") != "synthetic-business" || r.Headers.Get("Bigmodel-Organization") != "team-org" || r.Headers.Get("Bigmodel-Project") != "team-project" {
				t.Fatalf("wrong team quota request: url=%s headers=%v", r.URL, r.Headers)
			}
			return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":15}]}`), nil
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(`{"plans":[],"balances":[]}`), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"plans":[]}`), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
	}}
	cred := credential{
		Site: "zai", Device: "synthetic-device", Plan: "GLM Coding Team",
		Key: "expired-key", KeyID: "team-key-id", KeyOrg: "team-org", KeyProject: "team-project", KeyExpires: 1,
		Business: "Bearer synthetic-business", Org: "team-org", Project: "team-project", JWT: "synthetic-jwt",
	}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(cred)}, sender)
	if err != nil {
		t.Fatalf("quotaFetch failed: %v", err)
	}
	if len(q.Groups) != 1 || len(q.Groups[0].Buckets) != 1 || q.Groups[0].Buckets[0].Window != "5h" {
		t.Fatalf("unexpected team quota groups: %+v", q.Groups)
	}
	for _, m := range q.Summary {
		if m.Key == "five_hour_resets" || m.Key == "weekly_resets" || m.Key == "pending_claims" || m.Key == "subscription_period_end" || m.Format == "date" {
			t.Fatalf("unexpected summary metric on team credential: %+v", m)
		}
	}
}

// Regression (P1-3 + P0-3): zero pending_claims is omitted to reduce UI noise,
// and no metric with format "date" is emitted.
func TestQuotaFetchOmitsZeroPendingClaimsAndNeverEmitsDateFormat(t *testing.T) {
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/access_tokens"):
			return pluginapi.HTTPResponse{StatusCode: 503, Body: []byte(`{"code":503,"msg":"unavailable"}`)}, nil
		case strings.Contains(r.URL, "/usage/quota/limit"):
			return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":30}]}`), nil
		case strings.Contains(r.URL, "/coding-plan/reset/status"):
			return jsonReply(fmt.Sprintf(`{"available_five_hour_resets":[{"expire_at":%d}],"available_week_resets":[]}`, (now+3600)*1000)), nil
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(`{"plans":[],"balances":[]}`), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"plans":[]}`), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
	}}
	cred := credential{
		Site: "zai", Device: "synthetic-device", Plan: "Coding Pro",
		Key: "expired-key", KeyID: "personal-key-id", KeyOrg: "org", KeyProject: "proj", KeyExpires: 1,
		Business: "Bearer synthetic-business", JWT: "synthetic-jwt",
	}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(cred)}, sender)
	if err != nil {
		t.Fatalf("quotaFetch failed when access_tokens endpoint is down: %v", err)
	}
	seen := map[string]float64{}
	for _, m := range q.Summary {
		if m.Format == "date" || m.Key == "subscription_period_end" {
			t.Fatalf("unsupported date metric emitted: %+v", m)
		}
		seen[m.Key] = m.Value
	}
	if _, ok := seen["pending_claims"]; ok {
		t.Fatalf("zero pending_claims should be omitted, got summary=%+v", q.Summary)
	}
	if seen["five_hour_resets"] != 1 || seen["weekly_resets"] != 0 {
		t.Fatalf("personal account reset counts wrong: %+v", seen)
	}
}

// Regression (P2-4): quota.fetch RPC forwards host_callback_id to the sender.
func TestQuotaFetchRPCForwardsCallbackID(t *testing.T) {
	orig := makeSender
	t.Cleanup(func() { makeSender = orig })
	var gotCallback string
	makeSender = func(callbackID string) httpSender {
		gotCallback = callbackID
		return &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			return jsonReply(`{"limits":[]}`), nil
		}}
	}
	raw, _ := json.Marshal(rpcQuota{
		QuotaFetchRequest: pluginapi.QuotaFetchRequest{StorageJSON: storage(credential{Site: "zai", Device: "dev", Key: "key"})},
		CallbackID:        "cb-quota-fetch-42",
	})
	env := callPluginEnvelope("quota.fetch", raw)
	if !env.OK {
		t.Fatalf("quota.fetch envelope failed: %+v", env.Error)
	}
	if gotCallback != "cb-quota-fetch-42" {
		t.Fatalf("callbackID = %q, want cb-quota-fetch-42", gotCallback)
	}
}
