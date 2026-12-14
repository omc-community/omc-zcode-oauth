package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// handleResetSelection serves POST /v0/management/zcode/reset under CPA's
// authenticated Management API. It redeems an explicit reset window and then
// best-effort clears CPA's routing cooldown via resetCooldown so a cooled-down
// credential becomes routable immediately.
func handleResetSelection(
	req pluginapi.ManagementRequest,
	sender httpSender,
	loadCredential func(string) ([]byte, error),
	resetCooldown func(string) error,
) (pluginapi.ManagementResponse, error) {
	respond := func(status int, value any) (pluginapi.ManagementResponse, error) {
		body, err := json.Marshal(value)
		return pluginapi.ManagementResponse{StatusCode: status, Headers: http.Header{"Content-Type": {"application/json"}}, Body: body}, err
	}
	if req.Method != http.MethodPost {
		return respond(http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
	}
	var input struct {
		AuthIndex string `json:"auth_index"`
		ResetType string `json:"reset_type"`
	}
	if json.Unmarshal(req.Body, &input) != nil {
		return respond(http.StatusBadRequest, map[string]string{"error": "auth_index and reset_type (FIVE_HOUR or WEEK) are required"})
	}
	authIndex := strings.TrimSpace(input.AuthIndex)
	if authIndex == "" || (input.ResetType != "FIVE_HOUR" && input.ResetType != "WEEK") {
		return respond(http.StatusBadRequest, map[string]string{"error": "auth_index and reset_type (FIVE_HOUR or WEEK) are required"})
	}
	raw, err := loadCredential(authIndex)
	if err != nil {
		return respond(http.StatusNotFound, map[string]string{"error": "credential unavailable"})
	}
	var header struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &header) != nil || header.Type != credentialProvider {
		return respond(http.StatusUnprocessableEntity, map[string]string{"error": "credential is not a zcode credential"})
	}
	result, err := quotaReset(pluginapi.QuotaResetRequest{
		AuthIndex:   authIndex,
		StorageJSON: raw,
		Metadata:    map[string]any{"reset_type": input.ResetType},
	}, sender)
	if err != nil {
		return respond(resetErrorStatus(err), map[string]string{"error": err.Error()})
	}
	if resetCooldown != nil {
		if cooldownErr := resetCooldown(authIndex); cooldownErr != nil {
			result.Message += "; routing cooldown reset failed — clear cooldown manually if requests stay paused"
		}
	}
	return respond(http.StatusOK, result)
}
