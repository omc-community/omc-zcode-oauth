package main

import (
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestSubscriptionPeriodEndUsesCurrentPaidPeriod(t *testing.T) {
	sender := &fakeSender{reply: func(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if req.URL != "https://api.z.ai/api/biz/subscription/list" || req.Headers.Get("Authorization") != "business-token" {
			t.Fatal("wrong subscription request")
		}
		return jsonReply(`[{"status":"VALID","productName":"GLM Coding Pro","valid":"2026-12-12 05:37:48-2027-03-12 05:37:48","nextRenewTime":"2026-12-12","currentRenewTime":"2026-09-12","inCurrentPeriod":true,"autoRenew":0},{"status":"VALID","productName":"GLM Coding Pro","nextRenewTime":"2027-03-12","inCurrentPeriod":false}]`), nil
	}}
	metric := subscriptionPeriodEnd(sender, credential{Site: "zai", Key: "project-key", KeyID: "id", Business: "Bearer business-token", Plan: "GLM Coding Pro"})
	want := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC).Unix()
	if metric == nil || metric.Key != "subscription_period_end" || metric.Format != "date" || metric.Value != float64(want) {
		t.Fatalf("wrong paid-through metric: %+v", metric)
	}
}

func TestSubscriptionPeriodEndDoesNotGuessMissingDate(t *testing.T) {
	for _, body := range []string{`[]`, `[{"status":"VALID","productName":"Pro","valid":"2026-12-12-2027-03-12"}]`, `[{"status":"VALID","productName":"Other","nextRenewTime":"2026-12-12"}]`, `[{"status":"VALID","productName":"Pro","nextRenewTime":"invalid"}]`} {
		sender := &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) { return jsonReply(body), nil }}
		if got := subscriptionPeriodEnd(sender, credential{Site: "zai", Key: "key", Plan: "Pro"}); got != nil {
			t.Fatalf("invented expiry: %+v", got)
		}
	}
}
