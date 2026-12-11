package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestResetSelectionRequiresValidExplicitType(t *testing.T) {
	for _, body := range []string{`{}`, `{"auth_index":"synthetic-index"}`, `{"auth_index":"synthetic-index","reset_type":"AUTO"}`} {
		response, err := handleResetSelection(pluginapi.ManagementRequest{Method: "POST", Body: []byte(body)}, nil, func(string) ([]byte, error) { t.Fatal("invalid request read a credential"); return nil, nil })
		if err != nil || response.StatusCode != 400 {
			t.Fatalf("invalid selection accepted: %v", err)
		}
	}
}

func TestExplicitResetUsesOnlySelectedWindow(t *testing.T) {
	for _, kind := range []string{"FIVE_HOUR", "WEEK"} {
		t.Run(kind, func(t *testing.T) {
			posts := 0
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
			body, _ := json.Marshal(map[string]string{"auth_index": "synthetic-index", "reset_type": kind})
			response, err := handleResetSelection(pluginapi.ManagementRequest{Method: "POST", Body: body}, sender, func(index string) ([]byte, error) {
				if index != "synthetic-index" {
					t.Fatal("wrong credential index")
				}
				return storage(credential{Site: "zai", Device: "synthetic-device", Key: "synthetic-key"}), nil
			})
			if err != nil || response.StatusCode != 200 || posts != 1 {
				t.Fatalf("selected reset failed: status=%d err=%v", response.StatusCode, err)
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
	if err == nil || !strings.Contains(err.Error(), "no available FIVE_HOUR") {
		t.Fatal("missing selected card was not reported")
	}
}
