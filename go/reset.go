package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type resetLockEntry struct {
	mu   sync.Mutex
	refs int
}

var resetLocks = struct {
	sync.Mutex
	entries map[string]*resetLockEntry
}{entries: make(map[string]*resetLockEntry)}

func lockResetCredential(key string) func() {
	resetLocks.Lock()
	entry := resetLocks.entries[key]
	if entry == nil {
		entry = &resetLockEntry{}
		resetLocks.entries[key] = entry
	}
	entry.refs++
	resetLocks.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		resetLocks.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(resetLocks.entries, key)
		}
		resetLocks.Unlock()
	}
}

func resetCredentialLockKey(c credential, authIndex string) string {
	index := strings.TrimSpace(authIndex)
	if c.UID != "" || index != "" {
		return c.Site + "\x00" + c.UID + "\x00" + index
	}
	if c.KeyID != "" {
		return c.Site + "\x00key_id:" + c.KeyID
	}
	return c.Site + "\x00key:" + c.Key
}

type resetError struct {
	status   int
	code     string
	message  string
	upstream bool
}

func (e *resetError) Error() string { return e.message }

func newResetRejection(status int, code, message string) error {
	return &resetError{status: status, code: code, message: message}
}

func newResetUpstreamError(status int, code, message string) error {
	return &resetError{status: status, code: code, message: message, upstream: true}
}

func resetErrorStatus(err error) int {
	var re *resetError
	if errors.As(err, &re) && re.status > 0 {
		return re.status
	}
	var pe *pluginabi.Error
	if errors.As(err, &pe) && pe.HTTPStatus > 0 {
		return pe.HTTPStatus
	}
	return http.StatusBadGateway
}

// quotaResetRPC adapts generic CPA quota.reset calls for the C ABI boundary.
// Generic CPA endpoints pass persisted credential metadata in req.Metadata (not
// request-scoped parameters), so this entry point always uses exhausted-window
// auto-selection (explicitKind == "") and never reads req.Metadata["reset_type"].
// Business refusals return QuotaResetResponse{Success: false, Message: ...} so
// CPA surfaces the exact reason, while upstream transport/protocol failures
// return *pluginabi.Error so main.go preserves the status and message.
func quotaResetRPC(req pluginapi.QuotaResetRequest, sender httpSender) (pluginapi.QuotaResetResponse, error) {
	resp, err := quotaResetWithKind(req, "", sender)
	if err == nil {
		return resp, nil
	}
	var re *resetError
	if errors.As(err, &re) {
		if !re.upstream {
			return pluginapi.QuotaResetResponse{Success: false, Message: re.message}, nil
		}
		code := re.code
		if code == "" {
			code = "upstream_error"
		}
		status := re.status
		if status == 0 {
			status = http.StatusBadGateway
		}
		return pluginapi.QuotaResetResponse{}, pluginabi.NewError(code, re.message, status)
	}
	var pe *pluginabi.Error
	if errors.As(err, &pe) {
		return pluginapi.QuotaResetResponse{}, pe
	}
	return pluginapi.QuotaResetResponse{}, pluginabi.NewError("upstream_error", err.Error(), http.StatusBadGateway)
}

type resetCard struct {
	ID         json.RawMessage `json:"recordId"`
	GrantType  string          `json:"grantType"`
	Available  bool            `json:"available"`
	ExpireTime string          `json:"expireTime"`
}

type accountResetCard struct {
	Expires float64 `json:"expire_at"`
}

// ZCode account reset timestamps are Unix milliseconds. Accept legacy seconds
// as well, but compare all availability decisions in the same unit.
func accountResetExpiry(card accountResetCard) float64 {
	if card.Expires >= 1e11 {
		return card.Expires / 1000
	}
	return card.Expires
}

// resetCardUsable checks whether a customer-package-reset card is active and
// unexpired. Both api.z.ai and open.bigmodel.cn format naive expireTime values
// in Asia/Shanghai (UTC+8) without an explicit timezone suffix.
func resetCardUsable(card resetCard, now time.Time) bool {
	if !card.Available || len(card.ID) == 0 || string(card.ID) == "null" || string(card.ID) == `""` {
		return false
	}
	expiry, err := time.ParseInLocation("2006-01-02 15:04:05", card.ExpireTime, time.FixedZone("UTC+8", 8*3600))
	return err == nil && expiry.After(now)
}

func usableResetCards(cards []resetCard, now time.Time) int {
	count := 0
	for _, card := range cards {
		if resetCardUsable(card, now) {
			count++
		}
	}
	return count
}

func usableAccountResetCards(cards []accountResetCard, now time.Time) int {
	count := 0
	for _, card := range cards {
		if accountResetExpiry(card) > float64(now.Unix()) {
			count++
		}
	}
	return count
}

func resetSuccessMessage(kind string) string {
	return strings.ReplaceAll(kind, "_", " ") + " quota reset"
}

func requireZCodeCredentialType(raw []byte) error {
	var header struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &header) != nil || header.Type != credentialProvider {
		return newResetRejection(http.StatusUnprocessableEntity, "invalid_auth", "credential is not a zcode credential")
	}
	return nil
}

func legacyResetConfirmed(env apiEnvelope, code string) bool {
	if env.Success != nil && !*env.Success {
		return false
	}
	var data struct {
		Success *bool `json:"success"`
	}
	hasDataSuccess := len(env.Data) > 0 && json.Unmarshal(env.Data, &data) == nil && data.Success != nil
	if hasDataSuccess && !*data.Success {
		return false
	}
	if env.Success != nil && *env.Success {
		return true
	}
	if hasDataSuccess && *data.Success {
		return true
	}
	return code == "0" || code == "200"
}

// A manual reset consumes one card. Serialize quota checks and redemption per
// credential so concurrent calls on the same account cannot double-spend while
// unrelated accounts proceed in parallel. Retries of the same selected card
// reuse a stable RFC 4122 UUID v4 idempotency key.
func quotaReset(req pluginapi.QuotaResetRequest, sender httpSender) (pluginapi.QuotaResetResponse, error) {
	return quotaResetWithKind(req, "", sender)
}

func quotaResetWithKind(req pluginapi.QuotaResetRequest, explicitKind string, sender httpSender) (pluginapi.QuotaResetResponse, error) {
	if err := requireZCodeCredentialType(req.StorageJSON); err != nil {
		return pluginapi.QuotaResetResponse{}, err
	}
	c, err := readCredential(req.StorageJSON)
	if err != nil {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusUnprocessableEntity, "invalid_auth", "invalid ZCode credential")
	}
	if (c.Key == "" && c.KeyID == "") || c.Org != "" || c.Project != "" {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusUnprocessableEntity, "unsupported_credential", "manual resets require a personal Coding Plan credential")
	}
	if c.KeyID != "" && (c.Business == "" || c.JWT == "") {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusUnprocessableEntity, "invalid_auth", "ZCode account session required; sign in again")
	}
	kind := explicitKind
	if kind != "" && kind != "FIVE_HOUR" && kind != "WEEK" {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusBadRequest, "invalid_request", "invalid reset type; choose FIVE_HOUR or WEEK")
	}

	unlock := lockResetCredential(resetCredentialLockKey(c, req.AuthIndex))
	defer unlock()

	root := c.root()
	if c.Site == "bigmodel" {
		root = "https://open.bigmodel.cn"
	}
	auth := c.Key
	if c.KeyID != "" {
		auth = strings.TrimPrefix(c.Business, "Bearer ")
	}
	var raw json.RawMessage
	if kind == "" {
		raw, err = apiCall(sender, "GET", root+"/api/monitor/usage/quota/limit", auth, "", nil, nil)
		if err != nil {
			return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", fmt.Sprintf("check quota before reset: %v", err))
		}
		var quota struct {
			Limits []struct {
				Type       string  `json:"type"`
				Unit       int     `json:"unit"`
				Number     float64 `json:"number"`
				Percentage number  `json:"percentage"`
				Remaining  number  `json:"remaining"`
			} `json:"limits"`
		}
		if err = json.Unmarshal(raw, &quota); err != nil {
			return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", "invalid quota response")
		}
		for _, q := range quota.Limits {
			exhausted := q.Percentage.Known && q.Percentage.Value >= 100
			if q.Type == "CREDIT_LIMIT" && q.Remaining.Known {
				exhausted = q.Remaining.Value <= 0
			}
			window := codingPlanResetType(q.Type, q.Unit, q.Number)
			if window == "" || !exhausted {
				continue
			}
			if window == "WEEK" {
				kind = "WEEK"
				break
			}
			kind = window
		}
		if kind == "" {
			return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusConflict, "quota_not_exhausted", "neither the 5-hour nor weekly quota is exhausted; no reset card was used")
		}
	}
	if c.KeyID != "" {
		return resetWithAccountSession(sender, c, kind)
	}
	raw, err = apiCall(sender, "GET", root+"/api/biz/customer-package-reset/list?targetType=PERSONAL", c.Key, "", nil, nil)
	if err != nil {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", fmt.Sprintf("list reset cards: %v", err))
	}
	var cards struct {
		Five []resetCard `json:"fiveHourResets"`
		Week []resetCard `json:"weekResets"`
	}
	if err = json.Unmarshal(raw, &cards); err != nil {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", "invalid reset card response")
	}
	available := cards.Five
	if kind == "WEEK" {
		available = cards.Week
	}
	now := time.Now()
	var chosen *resetCard
	for i := range available {
		card := &available[i]
		if !resetCardUsable(*card, now) {
			continue
		}
		if chosen == nil || card.ExpireTime < chosen.ExpireTime {
			chosen = card
		}
	}
	if chosen == nil {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusConflict, "no_reset_card", fmt.Sprintf("no available %s reset card", kind))
	}
	requestID := stableUUID(c.Site + "\x00" + c.Key + "\x00" + kind + "\x00" + string(chosen.ID))
	grant := chosen.GrantType
	if grant == "" {
		grant = "GLOBAL"
	}
	env, code, err := apiCallEnvelope(sender, "POST", root+"/api/biz/customer-package-reset/use", c.Key, "", nil, map[string]any{
		"targetType": "PERSONAL", "resetType": kind, "recordId": chosen.ID, "grantType": grant, "requestId": requestID,
	})
	if err != nil {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", fmt.Sprintf("redeem reset card: %v; refresh quota before retrying", err))
	}
	if !legacyResetConfirmed(env, code) {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", "reset card redemption was not confirmed; refresh quota before retrying")
	}
	return pluginapi.QuotaResetResponse{Success: true, Message: resetSuccessMessage(kind)}, nil
}

// Current ZCode sessions redeem through the account API without exporting a
// permanent project secret. The backend chooses the oldest available card.
func resetWithAccountSession(sender httpSender, c credential, kind string) (pluginapi.QuotaResetResponse, error) {
	if c.JWT == "" || c.Business == "" {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusUnprocessableEntity, "invalid_auth", "ZCode account session required; sign in again")
	}
	headers := mapHeadersForAccountReset(c)
	endpoint := zcodeRoot + "/api/v1/coding-plan/reset"
	raw, err := apiCall(sender, "GET", endpoint+"/status", "Bearer "+c.JWT, c.Device, headers, nil)
	if err != nil {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", fmt.Sprintf("read account reset status: %v", err))
	}
	var status struct {
		Five       []accountResetCard `json:"available_five_hour_resets"`
		Week       []accountResetCard `json:"available_week_resets"`
		LatestFive *struct {
			UsedAt float64 `json:"used_at"`
		} `json:"latest_five_hour_reset_history"`
		LatestWeek *struct {
			UsedAt float64 `json:"used_at"`
		} `json:"latest_week_reset_history"`
	}
	if json.Unmarshal(raw, &status) != nil {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", "invalid account reset status")
	}
	cards := status.Five
	if kind == "WEEK" {
		cards = status.Week
	}
	nowUnix := float64(time.Now().Unix())
	expiry := float64(0)
	for _, card := range cards {
		if value := accountResetExpiry(card); value > nowUnix && (expiry == 0 || value < expiry) {
			expiry = value
		}
	}
	if expiry == 0 {
		return pluginapi.QuotaResetResponse{}, newResetRejection(http.StatusConflict, "no_reset_card", fmt.Sprintf("no available %s reset card", kind))
	}
	lastUsed := float64(0)
	if kind == "WEEK" && status.LatestWeek != nil {
		lastUsed = status.LatestWeek.UsedAt
	}
	if kind == "FIVE_HOUR" && status.LatestFive != nil {
		lastUsed = status.LatestFive.UsedAt
	}
	requestID := accountResetRequestID(c, kind, expiry, lastUsed)
	raw, err = apiCall(sender, "POST", endpoint+"/use", "Bearer "+c.JWT, c.Device, headers, map[string]any{"reset_type": kind, "idempotency_key": requestID})
	if err != nil {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", fmt.Sprintf("redeem account reset card: %v; refresh quota before retrying", err))
	}
	var result struct {
		Used bool `json:"used"`
	}
	if json.Unmarshal(raw, &result) != nil || !result.Used {
		return pluginapi.QuotaResetResponse{}, newResetUpstreamError(http.StatusBadGateway, "upstream_error", "account reset was not confirmed")
	}
	return pluginapi.QuotaResetResponse{Success: true, Message: resetSuccessMessage(kind)}, nil
}

func mapHeadersForAccountReset(c credential) http.Header {
	return http.Header{"X-Bigmodel-Authorization": {strings.TrimPrefix(c.Business, "Bearer ")}, "Bigmodel-Target-Type": {"PERSONAL"}}
}

// The account endpoint expects a UUID, as sent by the official client, rather
// than a 64-character hexadecimal digest. History disambiguates cards with the
// same expiry; a JWT refresh must not change an outstanding redemption key.
func accountResetRequestID(c credential, kind string, expiry, lastUsed float64) string {
	return stableUUID(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%.0f\x00%.0f", c.Site, c.UID, c.Device, kind, expiry, lastUsed))
}
