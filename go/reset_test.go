package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestManualResetSelectsExpiredWindowAndPreservesCard(t *testing.T) {
	for _, weekly := range []bool{false, true} {
		t.Run(fmt.Sprint(weekly), func(t *testing.T) {
			posts := 0
			sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(r.URL, "/quota/limit"):
					week := 20
					if weekly {
						week = 100
					}
					return jsonReply(fmt.Sprintf(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"percentage":100},{"type":"TOKENS_LIMIT","unit":6,"percentage":%d}]}`, week)), nil
				case strings.Contains(r.URL, "/reset/list"), strings.Contains(r.URL, "customer-package-reset/list"):
					card := `[{"recordId":1,"grantType":"OLD","available":true,"expireTime":"2020-01-01 00:00:00"},{"recordId":2,"grantType":"CAMPAIGN","available":true,"expireTime":"2099-01-01 00:00:00"}]`
					return jsonReply(`{"fiveHourResets":` + card + `,"weekResets":` + card + `}`), nil
				case strings.Contains(r.URL, "customer-package-reset/use"):
					posts++
					var body map[string]any
					if err := json.Unmarshal(r.Body, &body); err != nil {
						t.Fatal(err)
					}
					kind := "FIVE_HOUR"
					if weekly {
						kind = "WEEK"
					}
					if r.Method != "POST" || r.Headers.Get("Authorization") != "synthetic-key" || body["recordId"] != float64(2) || body["grantType"] != "CAMPAIGN" || body["resetType"] != kind || body["targetType"] != "PERSONAL" || len(body["requestId"].(string)) != 36 {
						t.Fatalf("invalid redemption request: %+v", body)
					}
					return jsonReply(`{"success":true}`), nil
				}
				return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request")
			}}
			resp, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
			if err != nil || !resp.Success || posts != 1 {
				t.Fatalf("reset=%+v err=%v posts=%d", resp, err, posts)
			}
		})
	}
}

func TestManualResetDoesNotSpendBeforeExhaustion(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if !strings.Contains(r.URL, "/quota/limit") {
			t.Fatal("unexpected request beyond quota check")
		}
		return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"percentage":20}]}`), nil
	}}
	resp, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
	if err == nil || resp.Success {
		t.Fatal("expected reset refusal")
	}
}

func TestAutomaticResetUsesDisplayedCodingPlanWindow(t *testing.T) {
	for _, tc := range []struct {
		unit   int
		number int
		want   string
	}{{3, 5, "FIVE_HOUR"}, {3, 0, "FIVE_HOUR"}, {6, 1, "WEEK"}, {6, 0, "WEEK"}, {4, 7, "WEEK"}, {3, 1, ""}, {6, 2, ""}, {4, 1, ""}} {
		t.Run(fmt.Sprintf("unit=%d/number=%d", tc.unit, tc.number), func(t *testing.T) {
			sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				if strings.Contains(r.URL, "/quota/limit") {
					return jsonReply(fmt.Sprintf(`{"limits":[{"type":"CREDIT_LIMIT","unit":%d,"number":%d,"remaining":0}]}`, tc.unit, tc.number)), nil
				}
				if tc.want != "" && strings.Contains(r.URL, "customer-package-reset/list") {
					return jsonReply(`{"fiveHourResets":[],"weekResets":[]}`), nil
				}
				t.Fatalf("unexpected request: %s %s", r.Method, r.URL)
				return pluginapi.HTTPResponse{}, nil
			}}
			_, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
			want := "neither the 5-hour nor weekly quota is exhausted"
			if tc.want != "" {
				want = "no available " + tc.want + " reset card"
			}
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want %s", err, want)
			}
		})
	}
}

func TestResetFalseSuccessEnvelopeIsRejected(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"code":200,"success":false,"msg":"rejected"}`)}, nil
	}}
	if _, err := apiCall(sender, "POST", "https://api.z.ai/synthetic-reset", "", "", nil, nil); err == nil {
		t.Fatal("rejected envelope reported success")
	}
}

func TestAccountSessionResetUsesOfficialProtocol(t *testing.T) {
	posts := 0
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if r.Headers.Get("Authorization") != "Bearer synthetic-jwt" || r.Headers.Get("X-Bigmodel-Authorization") != "synthetic-business" || r.Headers.Get("Bigmodel-Target-Type") != "PERSONAL" {
			t.Fatal("wrong account reset headers")
		}
		if strings.HasSuffix(r.URL, "/status") {
			return jsonReply(`{"available_five_hour_resets":[],"available_week_resets":[{"expire_at":1577836800000},{"expire_at":4102444800000}],"latest_week_reset_history":{"used_at":1796775995000}}`), nil
		}
		if strings.HasSuffix(r.URL, "/use") {
			posts++
			var body map[string]string
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			if body["reset_type"] != "WEEK" || len(body["idempotency_key"]) != 36 {
				t.Fatal("wrong account reset body")
			}
			return jsonReply(`{"used":true}`), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected account reset request")
	}}
	result, err := resetWithAccountSession(sender, credential{Site: "zai", JWT: "synthetic-jwt", Business: "Bearer synthetic-business", Device: "synthetic-device"}, "WEEK")
	if err != nil || !result.Success || posts != 1 {
		t.Fatalf("reset=%+v err=%v", result, err)
	}
}

func TestCreditQuotaResetRecognizesZeroRemaining(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "/quota/limit") {
			return jsonReply(`{"limits":[{"type":"CREDIT_LIMIT","unit":3,"remaining":0,"percentage":99},{"type":"CREDIT_LIMIT","unit":6,"remaining":100,"percentage":99}]}`), nil
		}
		if strings.Contains(r.URL, "customer-package-reset/list") {
			return jsonReply(`{"fiveHourResets":[],"weekResets":[]}`), nil
		}
		t.Fatal("unexpected redemption")
		return pluginapi.HTTPResponse{}, nil
	}}
	_, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
	if err == nil || !strings.Contains(err.Error(), "no available FIVE_HOUR reset card") {
		t.Fatalf("credit exhaustion was not recognized: %v", err)
	}
}

func TestResetCardCountsMatchRedemptionEligibility(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	cards := []resetCard{{ID: []byte(`1`), Available: true, ExpireTime: "2099-01-01 00:00:00"}, {ID: []byte(`2`), Available: true, ExpireTime: "2020-01-01 00:00:00"}, {ID: []byte(`3`), Available: true, ExpireTime: "invalid"}, {Available: true, ExpireTime: "2099-01-01 00:00:00"}}
	if got := usableResetCards(cards, now); got != 1 {
		t.Fatalf("usable cards=%d", got)
	}
	if got := usableAccountResetCards([]accountResetCard{{Expires: float64(now.Add(time.Hour).Unix())}, {Expires: float64(now.Add(-time.Hour).Unix())}, {}}, now); got != 1 {
		t.Fatalf("usable account cards=%d", got)
	}
}

func TestAccountResetExpiryMilliseconds(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	cards := []accountResetCard{{Expires: float64(now.Add(-time.Hour).UnixMilli())}, {Expires: float64(now.Add(time.Hour).UnixMilli())}, {Expires: float64(now.Add(-time.Hour).Unix())}, {Expires: float64(now.Add(time.Hour).Unix())}}
	if got := usableAccountResetCards(cards, now); got != 2 {
		t.Fatalf("usable cards = %d, want 2", got)
	}
}
func TestAccountResetRequestID(t *testing.T) {
	c := credential{Site: "zai", UID: "synthetic-user", Device: "synthetic-device", JWT: "old"}
	id := accountResetRequestID(c, "WEEK", 4102444800, 1)
	if len(id) != 36 || id[14] != '4' || !strings.Contains("89ab", string(id[19])) {
		t.Fatalf("invalid UUID %q", id)
	}
	c.JWT = "refreshed"
	if accountResetRequestID(c, "WEEK", 4102444800, 1) != id {
		t.Fatal("JWT rotation changes idempotency key")
	}
	if accountResetRequestID(c, "WEEK", 4102444800, 2) == id {
		t.Fatal("cards with same expiry share a consumed key")
	}
	if accountResetRequestID(c, "FIVE_HOUR", 4102444800, 1) == id {
		t.Fatal("reset types share a key")
	}
}
func TestAPIErrorIncludesParameterReason(t *testing.T) {
	err := (&apiError{Status: 400, Code: "3001", Message: "Invalid request parameters."}).Error()
	if !strings.Contains(err, "Invalid request parameters.") {
		t.Fatal("upstream cause hidden")
	}
}
