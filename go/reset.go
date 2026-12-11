package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var resetMu sync.Mutex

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

// A manual reset consumes one card. Serialize quota checks and redemption;
// retries of the same selected card use its stable vendor idempotency key.
func quotaReset(req pluginapi.QuotaResetRequest, sender httpSender) (pluginapi.QuotaResetResponse, error) {
	resetMu.Lock()
	defer resetMu.Unlock()
	c, err := readCredential(req.StorageJSON)
	if err != nil {
		return pluginapi.QuotaResetResponse{}, err
	}
	if c.Key == "" || c.Org != "" || c.Project != "" {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("manual resets require a personal Coding Plan credential")
	}
	root := c.root()
	if c.Site == "bigmodel" {
		root = "https://open.bigmodel.cn"
	}
	auth := c.Key
	if c.KeyID != "" {
		auth = strings.TrimPrefix(c.Business, "Bearer ")
	}
	kind, _ := req.Metadata["reset_type"].(string)
	if kind != "" && kind != "FIVE_HOUR" && kind != "WEEK" {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("invalid reset type; choose FIVE_HOUR or WEEK")
	}
	var raw json.RawMessage
	if kind == "" {
		raw, err = apiCall(sender, "GET", root+"/api/monitor/usage/quota/limit", auth, "", nil, nil)
		if err != nil {
			return pluginapi.QuotaResetResponse{}, fmt.Errorf("check quota before reset: %w", err)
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
			return pluginapi.QuotaResetResponse{}, fmt.Errorf("invalid quota response")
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
			return pluginapi.QuotaResetResponse{}, fmt.Errorf("neither the 5-hour nor weekly quota is exhausted; no reset card was used")
		}
	}
	if c.KeyID != "" {
		return resetWithAccountSession(sender, c, kind)
	}
	raw, err = apiCall(sender, "GET", root+"/api/biz/customer-package-reset/list?targetType=PERSONAL", c.Key, "", nil, nil)
	if err != nil {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("list reset cards: %w", err)
	}
	var cards struct {
		Five []resetCard `json:"fiveHourResets"`
		Week []resetCard `json:"weekResets"`
	}
	if err = json.Unmarshal(raw, &cards); err != nil {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("invalid reset card response")
	}
	available := cards.Five
	if kind == "WEEK" {
		available = cards.Week
	}
	var chosen *resetCard
	for i := range available {
		card := &available[i]
		if !resetCardUsable(*card, time.Now()) {
			continue
		}
		if chosen == nil || card.ExpireTime < chosen.ExpireTime {
			chosen = card
		}
	}
	if chosen == nil {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("no available %s reset card", kind)
	}
	digest := sha256.Sum256([]byte(c.Site + "\x00" + c.Key + "\x00" + kind + "\x00" + string(chosen.ID)))
	requestID := fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
	grant := chosen.GrantType
	if grant == "" {
		grant = "GLOBAL"
	}
	_, err = apiCall(sender, "POST", root+"/api/biz/customer-package-reset/use", c.Key, "", nil, map[string]any{
		"targetType": "PERSONAL", "resetType": kind, "recordId": chosen.ID, "grantType": grant, "requestId": requestID,
	})
	if err != nil {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("redeem reset card: %w; refresh quota before retrying", err)
	}
	return pluginapi.QuotaResetResponse{Success: true, Message: strings.ReplaceAll(kind, "_", " ") + " quota reset"}, nil
}

// Current ZCode sessions redeem through the account API without exporting a
// permanent project secret. The backend chooses the oldest available card.
func resetWithAccountSession(sender httpSender, c credential, kind string) (pluginapi.QuotaResetResponse, error) {
	if c.JWT == "" || c.Business == "" {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("ZCode account session required; sign in again")
	}
	headers := mapHeadersForAccountReset(c)
	endpoint := zcodeRoot + "/api/v1/coding-plan/reset"
	raw, err := apiCall(sender, "GET", endpoint+"/status", "Bearer "+c.JWT, c.Device, headers, nil)
	if err != nil {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("read account reset status: %w", err)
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
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("invalid account reset status")
	}
	cards := status.Five
	if kind == "WEEK" {
		cards = status.Week
	}
	expiry := float64(0)
	for _, card := range cards {
		if value := accountResetExpiry(card); value > float64(time.Now().Unix()) && (expiry == 0 || value < expiry) {
			expiry = value
		}
	}
	if expiry == 0 {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("no available %s reset card", kind)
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
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("redeem account reset card: %w; refresh quota before retrying", err)
	}
	var result struct {
		Used bool `json:"used"`
	}
	if json.Unmarshal(raw, &result) != nil || !result.Used {
		return pluginapi.QuotaResetResponse{}, fmt.Errorf("account reset was not confirmed")
	}
	return pluginapi.QuotaResetResponse{Success: true, Message: kind + " quota reset"}, nil
}

func mapHeadersForAccountReset(c credential) http.Header {
	return http.Header{"X-Bigmodel-Authorization": {strings.TrimPrefix(c.Business, "Bearer ")}, "Bigmodel-Target-Type": {"PERSONAL"}}
}

// The account endpoint expects a UUID, as sent by the official client, rather
// than a 64-character hexadecimal digest. History disambiguates cards with the
// same expiry; a JWT refresh must not change an outstanding redemption key.
func accountResetRequestID(c credential, kind string, expiry, lastUsed float64) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%.0f\x00%.0f", c.Site, c.UID, c.Device, kind, expiry, lastUsed)))
	digest[6] = (digest[6] & 0x0f) | 0x40
	digest[8] = (digest[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", digest[:4], digest[4:6], digest[6:8], digest[8:10], digest[10:16])
}
