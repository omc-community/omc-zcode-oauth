package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func persistedAuthJSON(credType string, c credential) []byte {
	var m map[string]any
	_ = json.Unmarshal(storage(c), &m)
	if credType != "" {
		m["type"] = credType
	}
	b, _ := json.Marshal(m)
	return b
}

func TestResetSelectionRequiresValidExplicitType(t *testing.T) {
	for _, body := range []string{`{}`, `{"auth_index":"synthetic-index"}`, `{"auth_index":"   ","reset_type":"FIVE_HOUR"}`, `{"auth_index":"synthetic-index","reset_type":"AUTO"}`} {
		response, err := handleResetSelection(
			pluginapi.ManagementRequest{Method: "POST", Body: []byte(body)},
			nil,
			func(string) ([]byte, error) { t.Fatal("invalid request read a credential"); return nil, nil },
			func(string) error { t.Fatal("invalid request reset cooldown"); return nil },
		)
		if err != nil || response.StatusCode != 400 {
			t.Fatalf("invalid selection accepted: status=%d err=%v", response.StatusCode, err)
		}
	}
}

func TestExplicitResetUsesOnlySelectedWindowAndClearsCooldown(t *testing.T) {
	for _, kind := range []string{"FIVE_HOUR", "WEEK"} {
		t.Run(kind, func(t *testing.T) {
			posts := 0
			cooldownClearedFor := ""
			sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				switch {
				case strings.Contains(r.URL, "customer-package-reset/list"):
					return jsonReply(`{"fiveHourResets":[{"recordId":1,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}],"weekResets":[{"recordId":2,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}]}`), nil
				case strings.Contains(r.URL, "customer-package-reset/use"):
					var body map[string]any
					if err := json.Unmarshal(r.Body, &body); err != nil {
						t.Fatal(err)
					}
					id := float64(1)
					if kind == "WEEK" {
						id = 2
					}
					if body["resetType"] != kind || body["recordId"] != id {
						t.Fatal("wrong reset window used")
					}
					posts++
					return jsonReply(`{}`), nil
				}
				return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request; explicit reset does not require exhausted quota")
			}}
			// Include surrounding whitespace to verify consistent AuthIndex trimming.
			body, _ := json.Marshal(map[string]string{"auth_index": "  synthetic-index  ", "reset_type": kind})
			response, err := handleResetSelection(
				pluginapi.ManagementRequest{Method: "POST", Body: body},
				sender,
				func(index string) ([]byte, error) {
					if index != "synthetic-index" {
						t.Fatalf("wrong credential index %q", index)
					}
					return persistedAuthJSON("zcode", credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"}), nil
				},
				func(index string) error {
					cooldownClearedFor = index
					return nil
				},
			)
			if err != nil || response.StatusCode != 200 || posts != 1 || cooldownClearedFor != "synthetic-index" {
				t.Fatalf("selected reset failed: status=%d err=%v posts=%d cooldown=%q", response.StatusCode, err, posts, cooldownClearedFor)
			}
		})
	}
}

// Regression (P1-2): cooldown callback failure after a card was redeemed must
// NOT roll back or fail the HTTP 200 response; it notes the warning in Message.
func TestExplicitResetCooldownFailureDoesNotFailSuccess(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "customer-package-reset/list") {
			return jsonReply(`{"fiveHourResets":[{"recordId":1,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}],"weekResets":[]}`), nil
		}
		return jsonReply(`{}`), nil
	}}
	body, _ := json.Marshal(map[string]string{"auth_index": "idx-1", "reset_type": "FIVE_HOUR"})
	response, err := handleResetSelection(
		pluginapi.ManagementRequest{Method: "POST", Body: body},
		sender,
		func(string) ([]byte, error) {
			return persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"}), nil
		},
		func(string) error {
			return errors.New("unsupported host callback")
		},
	)
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("expected 200 despite cooldown failure, got status=%d err=%v", response.StatusCode, err)
	}
	var result pluginapi.QuotaResetResponse
	if err := json.Unmarshal(response.Body, &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || !strings.Contains(result.Message, "cooldown") {
		t.Fatalf("expected Success=true with cooldown note, got %+v", result)
	}
}

// Regression (P2-1): semantic HTTP status codes for non-zcode credentials (422),
// unsupported team/gift plans (422), missing reset cards (409), and upstream
// failures (502).
func TestResetSelectionSemanticHTTPStatusCodes(t *testing.T) {
	cases := []struct {
		name       string
		raw        []byte
		reply      func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
		wantStatus int
	}{
		{
			name:       "non-zcode provider rejected with 422",
			raw:        persistedAuthJSON("claude", credential{Site: "zai", Device: "dev", Key: "k"}),
			wantStatus: 422,
		},
		{
			name:       "missing type rejected with 422",
			raw:        persistedAuthJSON("", credential{Site: "zai", Device: "dev", Key: "k"}),
			wantStatus: 422,
		},
		{
			name:       "team credential rejected with 422",
			raw:        persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k", Org: "org", Project: "proj"}),
			wantStatus: 422,
		},
		{
			name:       "gift credential rejected with 422",
			raw:        persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", JWT: "jwt"}),
			wantStatus: 422,
		},
		{
			name: "no available card returns 409",
			raw:  persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"}),
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return jsonReply(`{"fiveHourResets":[],"weekResets":[]}`), nil
			},
			wantStatus: 409,
		},
		{
			name: "upstream failure returns 502",
			raw:  persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"}),
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{}, fmt.Errorf("upstream transport failed")
			},
			wantStatus: 502,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cooldownCalled := false
			sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				if tc.reply == nil {
					t.Fatalf("unexpected upstream request %s", r.URL)
				}
				return tc.reply(r)
			}}
			body, _ := json.Marshal(map[string]string{"auth_index": "idx", "reset_type": "FIVE_HOUR"})
			resp, err := handleResetSelection(
				pluginapi.ManagementRequest{Method: "POST", Body: body},
				sender,
				func(string) ([]byte, error) { return tc.raw, nil },
				func(string) error { cooldownCalled = true; return nil },
			)
			if err != nil || resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d err=%v, want status=%d", resp.StatusCode, err, tc.wantStatus)
			}
			if cooldownCalled {
				t.Fatal("failed reset must not clear routing cooldown")
			}
		})
	}
}

func TestExplicitUnavailableWindowDoesNotUseOtherCard(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "customer-package-reset/list") {
			return jsonReply(`{"fiveHourResets":[],"weekResets":[{"recordId":2,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}]}`), nil
		}
		t.Fatal("attempted fallback or redemption")
		return pluginapi.HTTPResponse{}, nil
	}}
	_, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"}), Metadata: map[string]any{"reset_type": "FIVE_HOUR"}}, sender)
	if err == nil || !strings.Contains(err.Error(), "no available FIVE_HOUR") || resetErrorStatus(err) != 409 {
		t.Fatalf("missing selected card was not reported cleanly: err=%v status=%d", err, resetErrorStatus(err))
	}
}
