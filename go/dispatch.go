package main

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var pluginVersion = "0.2.5"

var makeSender = func(callbackID string) httpSender {
	return cpaSender{callbackID: callbackID}
}

type rpcAuthStart struct {
	pluginapi.AuthLoginStartRequest
	CallbackID string `json:"host_callback_id"`
}
type rpcAuthPoll struct {
	pluginapi.AuthLoginPollRequest
	CallbackID string `json:"host_callback_id"`
}
type rpcModel struct {
	pluginapi.AuthModelRequest
	CallbackID string `json:"host_callback_id"`
}
type rpcQuota struct {
	pluginapi.QuotaFetchRequest
	CallbackID string `json:"host_callback_id"`
}
type rpcReset struct {
	pluginapi.QuotaResetRequest
	CallbackID string `json:"host_callback_id"`
}
type rpcManagement struct {
	pluginapi.ManagementRequest
	CallbackID string `json:"host_callback_id"`
}
type rpcExecution struct {
	pluginapi.ExecutorRequest
	CallbackID string `json:"host_callback_id"`
	StreamID   string `json:"stream_id"`
}

func unmarshal(raw []byte, out any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if json.Unmarshal(raw, out) != nil {
		return pluginabi.NewError("invalid_request", "invalid plugin request", 400)
	}
	return nil
}
func registration() any {
	return map[string]any{"schema_version": pluginabi.SchemaVersion, "metadata": pluginapi.Metadata{Name: "OMC ZCode OAuth", Version: pluginVersion, Author: "Nolan Teh", GitHubRepository: "https://github.com/omc-community/omc-zcode-oauth", Logo: "https://raw.githubusercontent.com/omc-community/omc-zcode-oauth/refs/heads/main/assets/logo.png", ConfigFields: []pluginapi.ConfigField{
		{Name: "site", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{"zai", "bigmodel"}, Description: "Fallback sign-in site for a login request that names no entry: zai (the default) or bigmodel. The panel's Z.AI / BigModel sign-in entries pick their own site and do not read this."},
		{Name: "mode", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{"own", "team"}, Description: "Default OAuth plan selection (default own)."},
		{Name: "max_concurrency", Type: pluginapi.ConfigFieldTypeInteger, Description: "Maximum simultaneous requests per credential (default 3)."},
		{Name: "app_version", Type: pluginapi.ConfigFieldTypeString, Description: "ZCode client version (default 4.1.2)."},
		{Name: "team_language", Type: pluginapi.ConfigFieldTypeEnum, EnumValues: []string{"zh", "en"}, Description: "Team business API language (default en)."},
		{Name: "public_base_url", Type: pluginapi.ConfigFieldTypeString, Description: "Legacy public base URL, retained for configuration compatibility. Native OAuth login uses the vendor URL and does not use this setting (default empty)."},
	}}, "capabilities": map[string]any{"auth_provider": true, "model_provider": true, "executor": true, "executor_model_scope": "oauth", "executor_input_formats": []string{"claude"}, "executor_output_formats": []string{"claude"}, "quota_provider": true, "management_api": true}}
}
func handleMethod(method string, raw []byte) (any, error) {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		var r struct {
			ConfigYAML []byte `json:"config_yaml"`
		}
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		if err := configure(r.ConfigYAML); err != nil {
			return nil, pluginabi.NewError("invalid_config", err.Error(), 400)
		}
		return registration(), nil
	case "plugin.quiesce", "plugin.shutdown":
		return map[string]any{}, nil
	case "auth.identifier", "executor.identifier", "quota.identifier":
		if method == "auth.identifier" {
			// entries is schema 10; identifiers alone keep older hosts working.
			// credential_providers tells the host that credentials typed "zcode"
			// belong to this plugin, which is what every existing auth file carries.
			return map[string]any{
				"identifier":           zaiEntryID,
				"identifiers":          []string{zaiEntryID, bigmodelEntryID},
				"credential_providers": []string{credentialProvider},
				"entries":              authEntries(),
			}, nil
		}
		return map[string]string{"identifier": "zcode"}, nil
	case "auth.parse":
		var r pluginapi.AuthParseRequest
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		setAuthDir(r.Host.AuthDir)
		return parseAuth(r), nil
	case "auth.login.start":
		var r rpcAuthStart
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		setAuthDir(r.Host.AuthDir)
		v, err := startLogin(r.AuthLoginStartRequest, cpaSender{})
		if err != nil {
			return nil, pluginabi.NewError("auth_error", err.Error(), 502)
		}
		return v, nil
	case "auth.login.poll":
		var r rpcAuthPoll
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		setAuthDir(r.Host.AuthDir)
		v, err := pollLogin(r.AuthLoginPollRequest, cpaSender{})
		if err != nil {
			return nil, pluginabi.NewError("auth_error", err.Error(), 400)
		}
		return v, nil
	case "auth.refresh":
		return nil, pluginabi.NewError("reauth_required", "ZCode sessions cannot be refreshed; sign in again", 400)
	case "management.register":
		return map[string]any{
			"routes": []map[string]any{{"method": "POST", "path": "/zcode/reset"}},
			"resources": []map[string]any{
				{"path": "/zai.png", "menu": "", "description": "Z.AI sign-in logo."},
				{"path": "/bigmodel.png", "menu": "", "description": "BigModel sign-in logo."},
				{"path": "/omc.json", "menu": "", "description": "Public, optional OMC plugin declaration."},
			},
		}, nil
	case "management.handle":
		var r rpcManagement
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		if r.Path == "/v0/management/zcode/reset" || r.Path == "/zcode/reset" {
			return handleResetSelection(
				r.ManagementRequest,
				makeSender(r.CallbackID),
				func(index string) ([]byte, error) {
					var cred pluginapi.HostAuthGetResponse
					err := hostRPC(pluginabi.MethodHostAuthGet, map[string]any{"auth_index": index, "host_callback_id": r.CallbackID}, &cred)
					return cred.JSON, err
				},
				func(index string) error {
					var cleared pluginapi.HostRoutingResetCooldownResponse
					return hostRPC(pluginabi.MethodHostRoutingResetCooldown, pluginapi.HostRoutingResetCooldownRequest{AuthIndex: index}, &cleared)
				},
			)
		}
		return handleManagementResource(r.ManagementRequest)
	case "model.static":
		return pluginapi.ModelResponse{Provider: "zcode"}, nil
	case "model.for_auth":
		var r rpcModel
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		setAuthDir(r.Host.AuthDir)
		return modelsForAuth(r.AuthModelRequest, cpaSender{})
	case "quota.describe":
		return quotaDescription(), nil
	case "quota.fetch":
		var r rpcQuota
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		setAuthDir(r.Host.AuthDir)
		return quotaFetch(r.QuotaFetchRequest, makeSender(r.CallbackID))
	case "quota.reset":
		var r rpcReset
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		setAuthDir(r.Host.AuthDir)
		return quotaResetRPC(r.QuotaResetRequest, makeSender(r.CallbackID))
	case "executor.execute":
		var r rpcExecution
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		return execute(r.ExecutorRequest, makeSender(r.CallbackID))
	case "executor.execute_stream":
		var r rpcExecution
		if err := unmarshal(raw, &r); err != nil {
			return nil, err
		}
		return executeStream(r.ExecutorRequest, r.CallbackID, r.StreamID, makeSender(r.CallbackID))
	case "executor.count_tokens":
		return nil, pluginabi.NewError("not_supported", "ZCode does not provide a verified token-count endpoint", http.StatusNotImplemented)
	case "executor.http_request":
		return nil, pluginabi.NewError("not_supported", "unsupported executor HTTP request", http.StatusNotImplemented)
	default:
		return nil, pluginabi.NewError("unknown_method", "unknown plugin method", http.StatusNotImplemented)
	}
}

// callPluginEnvelope executes one plugin RPC and maps errors across the C ABI
// boundary: only *pluginabi.Error preserves its code, message and HTTP status,
// while any unmapped Go error falls back to a generic 500 plugin_error.
func callPluginEnvelope(method string, input []byte) pluginabi.Envelope {
	result, err := handleMethod(method, input)
	if err != nil {
		var p *pluginabi.Error
		if !errors.As(err, &p) {
			p = pluginabi.NewError("plugin_error", "plugin operation failed", http.StatusInternalServerError)
		}
		return pluginabi.Envelope{OK: false, Error: p}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return pluginabi.Envelope{OK: false, Error: pluginabi.NewError("serialization_error", "could not encode result", http.StatusInternalServerError)}
	}
	return pluginabi.Envelope{OK: true, Result: raw}
}
