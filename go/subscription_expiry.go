package main

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// subscriptionPeriodEnd reports the vendor's current paid-through calendar date.
// The subscription's "valid" range can describe the next billing period; it
// must not be used as evidence that the following quarter has already been paid.
func subscriptionPeriodEnd(sender httpSender, c credential) *pluginapi.QuotaMetric {
	if c.Key == "" || c.Plan == "" {
		return nil
	}
	auth := c.Key
	if c.KeyID != "" {
		auth = strings.TrimPrefix(c.Business, "Bearer ")
	}
	if auth == "" {
		return nil
	}
	raw, err := apiCall(sender, "GET", c.root()+"/api/biz/subscription/list", auth, "", nil, nil)
	if err != nil {
		return nil
	}
	var subscriptions []struct {
		Status          string `json:"status"`
		Product         string `json:"productName"`
		NextRenewTime   string `json:"nextRenewTime"`
		InCurrentPeriod *bool  `json:"inCurrentPeriod"`
	}
	if json.Unmarshal(raw, &subscriptions) != nil {
		return nil
	}
	var end time.Time
	for _, s := range subscriptions {
		if !strings.EqualFold(s.Status, "VALID") || !strings.EqualFold(strings.TrimSpace(s.Product), strings.TrimSpace(c.Plan)) || s.InCurrentPeriod != nil && !*s.InCurrentPeriod {
			continue
		}
		date, err := time.Parse("2006-01-02", strings.TrimSpace(s.NextRenewTime))
		if err != nil {
			continue
		}
		if end.IsZero() || date.Before(end) {
			end = date
		}
	}
	if end.IsZero() {
		return nil
	}
	// "date" is a UTC calendar date encoded as Unix seconds, not a token deadline.
	return &pluginapi.QuotaMetric{Key: "subscription_period_end", Label: "Paid through", Value: float64(end.Unix()), Format: "date"}
}
