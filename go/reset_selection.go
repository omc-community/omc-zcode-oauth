package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

// This route is registered under the authenticated Management API only.
func handleResetSelection(req pluginapi.ManagementRequest, sender httpSender, loadCredential func(string) ([]byte, error)) (pluginapi.ManagementResponse, error) {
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
	if json.Unmarshal(req.Body, &input) != nil || strings.TrimSpace(input.AuthIndex) == "" || (input.ResetType != "FIVE_HOUR" && input.ResetType != "WEEK") {
		return respond(http.StatusBadRequest, map[string]string{"error": "auth_index and reset_type (FIVE_HOUR or WEEK) are required"})
	}
	raw, err := loadCredential(strings.TrimSpace(input.AuthIndex))
	if err != nil {
		return respond(http.StatusNotFound, map[string]string{"error": "credential unavailable"})
	}
	result, err := quotaReset(pluginapi.QuotaResetRequest{AuthIndex: input.AuthIndex, StorageJSON: raw, Metadata: map[string]any{"reset_type": input.ResetType}}, sender)
	if err != nil {
		return respond(http.StatusBadGateway, map[string]string{"error": err.Error()})
	}
	return respond(http.StatusOK, result)
}
