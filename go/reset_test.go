package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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
					reqID, _ := body["requestId"].(string)
					if r.Method != "POST" || r.Headers.Get("Authorization") != "synthetic-key" || body["recordId"] != float64(2) || body["grantType"] != "CAMPAIGN" || body["resetType"] != kind || body["targetType"] != "PERSONAL" || len(reqID) != 36 || reqID[14] != '4' || !strings.Contains("89ab", string(reqID[19])) {
						t.Fatalf("invalid redemption request: %+v", body)
					}
					return jsonReply(`{"success":true}`), nil
				}
				return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request")
			}}
			resp, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
			wantMsg := "FIVE HOUR quota reset"
			if weekly {
				wantMsg = "WEEK quota reset"
			}
			if err != nil || !resp.Success || resp.Message != wantMsg || posts != 1 {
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
	resp, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
	if err == nil || resp.Success || resetErrorStatus(err) != 409 {
		t.Fatalf("expected 409 reset refusal, got resp=%+v err=%v status=%d", resp, err, resetErrorStatus(err))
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
			_, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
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
	if err != nil || !result.Success || result.Message != "WEEK quota reset" || posts != 1 {
		t.Fatalf("reset=%+v err=%v", result, err)
	}
}

func TestAccountSessionResetRejectsMissingBusinessAuthBeforeUpstreamCall(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatalf("incomplete project-token credential must not call upstream: %s", r.URL)
		return pluginapi.HTTPResponse{}, nil
	}}
	cred := credential{Site: "zai", Device: "dev", Key: "temp", KeyID: "key-1", JWT: "jwt-1"}
	_, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", cred)}, sender)
	if err == nil || resetErrorStatus(err) != 422 {
		t.Fatalf("expected 422 rejection, got err=%v status=%d", err, resetErrorStatus(err))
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
	_, err := quotaReset(pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"})}, sender)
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

// Regression (P2-5): apiError truncates long multi-byte UTF-8 messages cleanly
// on rune boundaries without producing invalid UTF-8 sequences.
func TestAPIErrorIncludesParameterReasonAndTruncatesValidUTF8(t *testing.T) {
	err := (&apiError{Status: 400, Code: "3001", Message: "Invalid request parameters."}).Error()
	if !strings.Contains(err, "Invalid request parameters.") {
		t.Fatal("upstream cause hidden")
	}
	longChinese := strings.Repeat("参数校验失败说明", 50) // 400 runes, 1200 bytes
	got := (&apiError{Status: 400, Code: "3001", Message: longChinese}).Error()
	if !utf8.ValidString(got) {
		t.Fatalf("truncated error is not valid UTF-8: %q", got)
	}
	_, msgPart, ok := strings.Cut(got, ": ")
	if !ok || len([]rune(msgPart)) != 256 {
		t.Fatalf("expected 256 runes in truncated message, got %d runes", len([]rune(msgPart)))
	}
}

// Regression (P1-5): resets for unrelated credentials execute in parallel
// while concurrent resets for the same credential serialize.
func TestResetLocksPerCredentialOnly(t *testing.T) {
	t.Run("different accounts run concurrently", func(t *testing.T) {
		started, release := make(chan struct{}), make(chan struct{})
		slowDone := make(chan error, 1)
		defer func() {
			close(release)
			if err := <-slowDone; err != nil {
				t.Error(err)
			}
		}()
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if r.Headers.Get("Authorization") == "slow-key" && strings.Contains(r.URL, "customer-package-reset/list") {
				close(started)
				<-release
			}
			if strings.Contains(r.URL, "customer-package-reset/list") {
				return jsonReply(`{"fiveHourResets":[{"recordId":1,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}],"weekResets":[]}`), nil
			}
			return jsonReply(`{"success":true}`), nil
		}}
		go func() {
			_, err := quotaResetWithKind(pluginapi.QuotaResetRequest{
				AuthIndex:   "idx-slow",
				StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", UID: "uid-slow", Device: "dev", Key: "slow-key"}),
			}, "FIVE_HOUR", sender)
			slowDone <- err
		}()
		<-started
		fastDone := make(chan error, 1)
		go func() {
			_, err := quotaResetWithKind(pluginapi.QuotaResetRequest{
				AuthIndex:   "idx-fast",
				StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", UID: "uid-fast", Device: "dev", Key: "fast-key"}),
			}, "FIVE_HOUR", sender)
			fastDone <- err
		}()
		select {
		case err := <-fastDone:
			if err != nil {
				t.Fatalf("fast account reset failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("unrelated account reset blocked on stalled account")
		}
	})

	t.Run("same account serializes concurrent resets", func(t *testing.T) {
		var inFlight atomic.Int32
		var maxInFlight atomic.Int32
		var listCalls atomic.Int32
		firstEntered, secondEntered, releaseFirst := make(chan struct{}), make(chan struct{}), make(chan struct{})
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.Contains(r.URL, "customer-package-reset/list") {
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				switch listCalls.Add(1) {
				case 1:
					close(firstEntered)
					<-releaseFirst
				case 2:
					close(secondEntered)
				}
				inFlight.Add(-1)
				return jsonReply(`{"fiveHourResets":[{"recordId":1,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}],"weekResets":[]}`), nil
			}
			return jsonReply(`{"success":true}`), nil
		}}
		req := pluginapi.QuotaResetRequest{
			AuthIndex:   "idx-same",
			StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", UID: "uid-same", Device: "dev", Key: "same-key"}),
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := quotaResetWithKind(req, "FIVE_HOUR", sender); err != nil {
				t.Error(err)
			}
		}()
		<-firstEntered
		go func() {
			defer wg.Done()
			if _, err := quotaResetWithKind(req, "FIVE_HOUR", sender); err != nil {
				t.Error(err)
			}
		}()
		select {
		case <-secondEntered:
			close(releaseFirst)
			t.Fatal("second reset entered upstream before first reset completed")
		case <-time.After(30 * time.Millisecond):
			close(releaseFirst)
		}
		wg.Wait()
		if maxInFlight.Load() != 1 {
			t.Fatalf("same-account resets overlapped: maxInFlight=%d", maxInFlight.Load())
		}
	})
}

// Regression (P0-2): quota.reset through handleMethod / callPluginEnvelope must
// return QuotaResetResponse{Success:false, Message:...} for business refusals
// and *pluginabi.Error (never 500 plugin_error) for upstream failures.
func TestQuotaResetCABIBoundaryPreservesReasonsAndStatuses(t *testing.T) {
	orig := makeSender
	t.Cleanup(func() { makeSender = orig })

	t.Run("business refusal returns QuotaResetResponse with exact message", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			req     pluginapi.QuotaResetRequest
			reply   func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
			wantMsg string
		}{
			{
				name:    "non-zcode credential rejected",
				req:     pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("claude", credential{Site: "zai", Device: "dev", Key: "k"})},
				wantMsg: "not a zcode credential",
			},
			{
				name:    "missing type rejected",
				req:     pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("", credential{Site: "zai", Device: "dev", Key: "k"})},
				wantMsg: "not a zcode credential",
			},
			{
				name:    "gift credential unsupported",
				req:     pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", JWT: "jwt"})},
				wantMsg: "personal Coding Plan",
			},
			{
				name:    "team credential unsupported",
				req:     pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k", Org: "o", Project: "p"})},
				wantMsg: "personal Coding Plan",
			},
			{
				name: "persisted metadata reset_type is ignored by generic quota.reset",
				req:  pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"}), Metadata: map[string]any{"reset_type": "WEEK"}},
				reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					if !strings.Contains(r.URL, "/quota/limit") {
						t.Fatalf("generic reset bypassed exhaustion check: %s", r.URL)
					}
					return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":40},{"type":"TOKENS_LIMIT","unit":6,"number":1,"percentage":10}]}`), nil
				},
				wantMsg: "neither the 5-hour nor weekly quota is exhausted",
			},
			{
				name: "quota not exhausted",
				req:  pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"})},
				reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":40}]}`), nil
				},
				wantMsg: "neither the 5-hour nor weekly quota is exhausted",
			},
			{
				name: "no available card for exhausted weekly window",
				req:  pluginapi.QuotaResetRequest{StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"})},
				reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
					if strings.Contains(r.URL, "/quota/limit") {
						return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":6,"number":1,"percentage":100}]}`), nil
					}
					return jsonReply(`{"fiveHourResets":[],"weekResets":[]}`), nil
				},
				wantMsg: "no available WEEK reset card",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				makeSender = func(string) httpSender {
					return &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
						if tc.reply != nil {
							return tc.reply(r)
						}
						t.Fatalf("unexpected upstream request %s", r.URL)
						return pluginapi.HTTPResponse{}, nil
					}}
				}
				raw, _ := json.Marshal(rpcReset{QuotaResetRequest: tc.req, CallbackID: "cb-reset"})
				env := callPluginEnvelope("quota.reset", raw)
				if !env.OK {
					t.Fatalf("business refusal degraded to RPC error: %+v", env.Error)
				}
				var resp pluginapi.QuotaResetResponse
				if err := json.Unmarshal(env.Result, &resp); err != nil {
					t.Fatal(err)
				}
				if resp.Success || !strings.Contains(resp.Message, tc.wantMsg) {
					t.Fatalf("got resp=%+v, want Success=false containing %q", resp, tc.wantMsg)
				}
			})
		}
	})

	t.Run("upstream failure returns explicit pluginabi.Error not 500 plugin_error", func(t *testing.T) {
		makeSender = func(string) httpSender {
			return &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				if strings.Contains(r.URL, "/quota/limit") {
					return jsonReply(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":100}]}`), nil
				}
				if strings.Contains(r.URL, "customer-package-reset/list") {
					return jsonReply(`{"fiveHourResets":[{"recordId":1,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}],"weekResets":[]}`), nil
				}
				return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"code":3001,"msg":"Invalid request parameters."}`)}, nil
			}}
		}
		raw, _ := json.Marshal(rpcReset{
			QuotaResetRequest: pluginapi.QuotaResetRequest{
				StorageJSON: persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"}),
			},
			CallbackID: "cb-reset-err",
		})
		env := callPluginEnvelope("quota.reset", raw)
		if env.OK || env.Error == nil {
			t.Fatalf("expected error envelope, got %+v", env)
		}
		if env.Error.HTTPStatus != 502 || env.Error.Code == "plugin_error" || !strings.Contains(env.Error.Message, "Invalid request parameters.") {
			t.Fatalf("upstream error was swallowed: %+v", env.Error)
		}
	})
}

// Regression (P2-3): legacy permanent-key reset redemption must require an
// explicit confirmation signal and reject empty / {} / null / success:false
// payloads without reporting success or clearing routing cooldown.
func TestLegacyResetConfirmationValidation(t *testing.T) {
	cases := []struct {
		name         string
		body         string
		wantOK       bool
		wantCooldown bool
	}{
		{name: "empty object rejected", body: `{}`, wantOK: false},
		{name: "null payload rejected", body: `null`, wantOK: false},
		{name: "empty body rejected", body: ``, wantOK: false},
		{name: "explicit success false rejected", body: `{"code":200,"success":false,"msg":"denied"}`, wantOK: false},
		{name: "data success false with code 0 rejected", body: `{"code":0,"data":{"success":false}}`, wantOK: false},
		{name: "top-level success true overridden by data success false", body: `{"code":0,"success":true,"data":{"success":false}}`, wantOK: false},
		{name: "top-level success false overrides data success true", body: `{"code":200,"success":false,"data":{"success":true}}`, wantOK: false},
		{name: "code 200 with success true confirmed", body: `{"code":200,"success":true}`, wantOK: true, wantCooldown: true},
		{name: "code 0 envelope confirmed", body: `{"code":0}`, wantOK: true, wantCooldown: true},
		{name: "code 0 with empty object data confirmed", body: `{"code":0,"data":{}}`, wantOK: true, wantCooldown: true},
		{name: "top-level success true confirmed", body: `{"success":true}`, wantOK: true, wantCooldown: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cooldownCleared := false
			sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				if strings.Contains(r.URL, "customer-package-reset/list") {
					return jsonReply(`{"fiveHourResets":[{"recordId":1,"grantType":"GLOBAL","available":true,"expireTime":"2099-01-01 00:00:00"}],"weekResets":[]}`), nil
				}
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(tc.body)}, nil
			}}
			reqBody, _ := json.Marshal(map[string]string{"auth_index": "idx-confirm", "reset_type": "FIVE_HOUR"})
			resp, err := handleResetSelection(
				pluginapi.ManagementRequest{Method: "POST", Body: reqBody},
				sender,
				func(string) ([]byte, error) {
					return persistedAuthJSON("zcode", credential{Site: "zai", Device: "dev", Key: "k"}), nil
				},
				func(string) error {
					cooldownCleared = true
					return nil
				},
			)
			if err != nil {
				t.Fatalf("unexpected handler error: %v", err)
			}
			if tc.wantOK {
				if resp.StatusCode != 200 {
					t.Fatalf("expected 200 for %s, got %d body=%s", tc.body, resp.StatusCode, string(resp.Body))
				}
			} else {
				if resp.StatusCode != 502 {
					t.Fatalf("expected 502 rejection for %s, got %d body=%s", tc.body, resp.StatusCode, string(resp.Body))
				}
			}
			if cooldownCleared != tc.wantCooldown {
				t.Fatalf("cooldownCleared = %v, want %v", cooldownCleared, tc.wantCooldown)
			}
		})
	}
}
