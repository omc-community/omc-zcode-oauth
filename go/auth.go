package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const zcodeRoot = "https://zcode.z.ai"

type credential struct {
	Business   string `json:"business,omitempty"`
	KeyID      string `json:"key_id,omitempty"`
	KeyOrg     string `json:"key_org,omitempty"`
	KeyProject string `json:"key_project,omitempty"`
	KeyExpires int64  `json:"key_expires,omitempty"`
	Site       string `json:"site"`
	Base       string `json:"base"`
	Key        string `json:"key"`
	JWT        string `json:"jwt"`
	Device     string `json:"device"`
	Plan       string `json:"plan"`
	Org        string `json:"org"`
	Project    string `json:"project"`
	UID        string `json:"uid"`
}

func (c credential) root() string {
	if c.Site == "bigmodel" {
		return "https://bigmodel.cn"
	}
	return "https://api.z.ai"
}
func (c credential) base() string {
	if c.Site == "bigmodel" {
		return "https://open.bigmodel.cn/api/anthropic"
	}
	return "https://api.z.ai/api/anthropic"
}
func readCredential(b []byte) (credential, error) {
	var c credential
	if json.Unmarshal(b, &c) != nil || (c.Site != "zai" && c.Site != "bigmodel") || c.Device == "" || (c.Key == "" && c.JWT == "") {
		return c, errors.New("invalid zcode credential")
	}
	return c, nil
}
func field(m map[string]any, k, fallback string) string {
	if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

type vendorLoginFlow struct {
	FlowID   string
	URL      string
	Interval uint32
	Expires  int64
}

func beginVendorFlow(sender httpSender, site string, bearerBytes []byte) (vendorLoginFlow, error) {
	var flow vendorLoginFlow
	bearer, device := deriveStateValues(bearerBytes)
	data, err := apiCall(sender, "POST", zcodeRoot+"/api/v1/oauth/cli/init", "Bearer "+bearer, device, nil, map[string]string{"provider": site})
	if err != nil {
		return flow, err
	}
	var response struct {
		FlowID   string `json:"flow_id"`
		URL      string `json:"authorize_url"`
		Interval uint32 `json:"poll_interval_sec"`
		Expires  int64  `json:"expires_at"`
	}
	if json.Unmarshal(data, &response) != nil || response.FlowID == "" || response.Expires <= time.Now().Unix() {
		return flow, errors.New("ZCode returned an invalid login flow")
	}
	u, err := url.Parse(response.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return flow, errors.New("ZCode returned an invalid authorization URL")
	}
	// CLI init owns the provider callback and its state. That server-side
	// callback completes the flow consumed by pollVendorFlow; preserve the
	// authorization URL verbatim rather than sending the browser to the
	// desktop app's deep-link bridge.
	return vendorLoginFlow{FlowID: response.FlowID, URL: response.URL, Interval: response.Interval, Expires: response.Expires}, nil
}

func startLogin(req pluginapi.AuthLoginStartRequest, sender httpSender) (pluginapi.AuthLoginStartResponse, error) {
	var out pluginapi.AuthLoginStartResponse
	cfg := getConfig()
	mode := field(req.Metadata, "mode", cfg.Mode)
	if mode != "own" && mode != "team" {
		return out, errors.New("invalid login mode")
	}
	if req.Host.AuthDir == "" {
		return out, errors.New("CPA auth directory unavailable")
	}
	site, err := loginSite(req.Provider, req.Metadata, cfg.Site)
	if err != nil {
		return out, err
	}
	key, err := loadStateKey(req.Host.AuthDir)
	if err != nil {
		return out, err
	}
	nonce, err := newNonce()
	if err != nil {
		return out, errors.New("cannot generate login state")
	}
	bearerBytes, err := newRandomBytes(32)
	if err != nil {
		return out, errors.New("cannot generate login bearer")
	}
	flow, err := beginVendorFlow(sender, site, bearerBytes)
	if err != nil {
		return out, err
	}
	state, err := sealState(key, loginState{FlowID: flow.FlowID, Site: site, Mode: mode, Expires: flow.Expires, Interval: flow.Interval, Nonce: nonce, Bearer: bearerBytes})
	if err != nil {
		return out, err
	}
	return pluginapi.AuthLoginStartResponse{Provider: "zcode", URL: flow.URL, State: state, ExpiresAt: time.Unix(flow.Expires, 0).UTC()}, nil
}

// loginSite resolves the sign-in site: the portal the user picked wins, then an
// explicit metadata value, then the configured default, then Z.AI. The native
// host forwards authenticated login query parameters into Metadata; an invalid
// override must never fall back.
func loginSite(provider string, metadata map[string]any, configured string) (string, error) {
	site := configured
	portal, err := siteForProvider(provider)
	if err != nil {
		return "", err
	}
	if portal != "" {
		return portal, nil
	}
	if raw, present := metadata["site"]; present {
		value, ok := raw.(string)
		if !ok {
			return "", errors.New("invalid login site: use zai or bigmodel")
		}
		site = strings.TrimSpace(value)
	}
	// Empty and "auto" mean Z.AI so a console that sends no site hint — OMC's
	// connect flow — still reaches the vendor's authorize page.
	if site == "" || site == "auto" {
		site = "zai"
	}
	if site != "zai" && site != "bigmodel" {
		return "", errors.New("invalid login site: use zai or bigmodel")
	}
	return site, nil
}

// OAuth login entries registered with the host. The identifier is the provider
// key CPA routes login, poll, and callback requests by; the display name and
// logo let a console render each portal as its own card instead of reusing the
// plugin's single name and mark for both.
const (
	zaiEntryID      = "zcode-zai"
	bigmodelEntryID = "zcode-bigmodel"
	// credentialProvider is the provider key every credential this plugin writes
	// carries. It is declared as a credential provider below so a host resolving
	// an existing "type": "zcode" auth file still finds this plugin, and so a
	// re-login of such a file lands on a real entry instead of being rejected.
	credentialProvider = "zcode"
)

// authEntries publishes one entry per portal. Values match the identifiers in
// Identifiers(); see dispatch.go for the wire response.
func authEntries() []pluginapi.AuthProviderEntry {
	return []pluginapi.AuthProviderEntry{
		{Identifier: zaiEntryID, Name: "Z.AI", Logo: resourceAssetURL("zai.png")},
		{Identifier: bigmodelEntryID, Name: "BigModel", Logo: resourceAssetURL("bigmodel.png")},
	}
}

// siteForProvider maps a login entry to its vendor site. An empty provider is
// not an entry — the host sends the bare plugin key on panels that only know the
// singular identifier, and existing auth files carry "type": "zcode" — so both
// fall through to the configured site. An identifier that is neither an entry
// nor the plugin's own credential key is a caller error rather than a silent
// Z.AI sign-in.
func siteForProvider(provider string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", credentialProvider:
		return "", nil
	case zaiEntryID:
		return "zai", nil
	case bigmodelEntryID:
		return "bigmodel", nil
	default:
		return "", errors.New("unknown login entry: use " + zaiEntryID + " or " + bigmodelEntryID)
	}
}

// entryForSite is the login entry a credential came from. It is the inverse of
// siteForProvider and is what gets persisted as oauth_provider.
func entryForSite(site string) string {
	if site == "bigmodel" {
		return bigmodelEntryID
	}
	return zaiEntryID
}

func pollLogin(req pluginapi.AuthLoginPollRequest, sender httpSender) (pluginapi.AuthLoginPollResponse, error) {
	pending := pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending}
	key, err := loadStateKey(req.Host.AuthDir)
	if err != nil {
		return pending, err
	}
	s, err := openState(key, req.State)
	if err != nil {
		return pending, err
	}
	if s.Choice {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "ZCode site selection expired; choose zai or bigmodel and start sign-in again"}, nil
	}
	if time.Now().Unix() >= s.Expires {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "ZCode sign-in expired; sign in again"}, nil
	}
	return pollVendorFlow(s, sender)
}

func pollVendorFlow(s loginState, sender httpSender) (pluginapi.AuthLoginPollResponse, error) {
	pending := pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending}
	bearer, device := deriveStateValues(s.Bearer)
	data, err := apiCall(sender, "GET", zcodeRoot+"/api/v1/oauth/cli/poll/"+url.PathEscape(s.FlowID), "Bearer "+bearer, device, nil, nil)
	if err != nil {
		var e *apiError
		if errors.As(err, &e) && e.Status >= 400 && e.Status < 500 && e.Status != 408 && e.Status != 429 {
			return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: fmt.Sprintf("ZCode sign-in failed (HTTP %d, code %s)", e.Status, e.Code)}, nil
		}
		return pending, nil
	}
	var response struct {
		Status string `json:"status"`
		Token  string `json:"token"`
		ZAI    struct {
			Access string `json:"access_token"`
		} `json:"zai"`
		Bigmodel struct {
			Access    string `json:"access_token"`
			Alternate string `json:"accessToken"`
		} `json:"bigmodel"`
		User struct {
			Email string          `json:"email"`
			Name  string          `json:"name"`
			ID    json.RawMessage `json:"user_id"`
		} `json:"user"`
	}
	if json.Unmarshal(data, &response) != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "ZCode returned an invalid login response"}, nil
	}
	if response.Status == "pending" || response.Status == "" {
		return pending, nil
	}
	if response.Status != "ready" {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "ZCode sign-in was declined"}, nil
	}
	siteToken := response.ZAI.Access
	if s.Site == "bigmodel" {
		siteToken = response.Bigmodel.Access
		if siteToken == "" {
			siteToken = response.Bigmodel.Alternate
		}
	}
	if siteToken == "" || response.Token == "" {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "ZCode login response is missing required credentials"}, nil
	}
	uid := rawString(response.User.ID)
	label := strings.TrimSuffix(response.User.Email, "@phone.local")
	if label == "" {
		label = response.User.Name
	}
	if uid == "" {
		uid = label
	}
	if uid == "" {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "ZCode login response is missing user identity"}, nil
	}
	c, err := chooseCredential(sender, s.Site, s.Mode, siteToken, response.Token, device, uid)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: err.Error()}, nil
	}
	if c.Org != "" && c.Project != "" {
		label += " (team)"
	}
	dataJSON, err := json.Marshal(c)
	if err != nil {
		return pending, errors.New("cannot encode credential")
	}
	sum := sha256.Sum256([]byte(s.Site + "\x00" + uid + "\x00" + c.Org + "\x00" + c.Project))
	id := "zcode-" + hex.EncodeToString(sum[:12]) + ".json"
	// oauth_provider records which login entry produced this credential, so a
	// console can attribute it to a card and a re-login can find its portal.
	auth := pluginapi.AuthData{Provider: credentialProvider, ID: id, FileName: id, Label: label, StorageJSON: dataJSON, Metadata: map[string]any{"email": label, "type": credentialProvider, "oauth_provider": entryForSite(s.Site)}}
	if c.Key == "" {
		if expiry := jwtExpiry(c.JWT); expiry > 0 {
			auth.NextRefreshAfter = time.Unix(expiry, 0).UTC()
		}
	}
	return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusSuccess, Auth: auth}, nil
}

func newRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

func rawString(v json.RawMessage) string {
	var s string
	if json.Unmarshal(v, &s) == nil {
		return strings.TrimSpace(s)
	}
	if len(v) > 0 && string(v) != "null" {
		return string(v)
	}
	return ""
}
func jwtExpiry(s string) int64 {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return 0
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	_ = json.Unmarshal(b, &c)
	return c.Exp
}
func parseAuth(req pluginapi.AuthParseRequest) pluginapi.AuthParseResponse {
	// Provider is a login entry here as well as the credential key: the host may
	// ask for "zcode-zai", the entry's own key, or the bare "zcode" an existing
	// auth file carries. Anything else is somebody else's credential.
	if _, err := siteForProvider(req.Provider); err != nil {
		return pluginapi.AuthParseResponse{}
	}
	var persisted struct {
		Type  string `json:"type"`
		Email string `json:"email"`
	}
	if json.Unmarshal(req.RawJSON, &persisted) != nil || persisted.Type != credentialProvider {
		return pluginapi.AuthParseResponse{}
	}
	c, err := readCredential(req.RawJSON)
	if err != nil {
		return pluginapi.AuthParseResponse{}
	}
	name := req.FileName
	if name == "" {
		name = req.Path
	}
	// The auth file also carries the host-managed metadata the management API
	// writes next to the credential (note, prefix, priority, proxy_url, and the
	// rest). CPA rebuilds the runtime record from this map on every reload, so a
	// parser that answers with identity keys alone makes those fields look
	// unpersisted the moment the file is re-read.
	metadata := persistedMetadata(req.RawJSON, c)
	metadata["email"] = persisted.Email
	metadata["type"] = credentialProvider
	metadata["oauth_provider"] = entryForSite(c.Site)
	a := pluginapi.AuthData{Provider: credentialProvider, ID: name, FileName: req.FileName, Label: persisted.Email, StorageJSON: append([]byte(nil), req.RawJSON...), Metadata: metadata}
	if c.Key == "" {
		if exp := jwtExpiry(c.JWT); exp > 0 {
			a.NextRefreshAfter = time.Unix(exp, 0).UTC()
		}
	}
	return pluginapi.AuthParseResponse{Handled: true, Auth: a}
}

// persistedMetadata returns the host-managed fields of an auth file: everything
// the management API writes next to the credential (note, prefix, priority,
// proxy_url, headers, excluded models, model aliases, request retry, ...). CPA
// rebuilds the runtime record from this map on every reload, so a parser that
// answers with identity keys alone makes those fields read back as unpersisted.
//
// The credential's own fields are removed: they are carried by StorageJSON, and
// the host merges metadata over storage when it saves, so echoing them here
// would let a value captured at parse time overwrite a refreshed credential.
func persistedMetadata(raw []byte, own any) map[string]any {
	var metadata map[string]any
	if json.Unmarshal(raw, &metadata) != nil || metadata == nil {
		return make(map[string]any)
	}
	for _, key := range credentialJSONKeys(own) {
		delete(metadata, key)
	}
	return metadata
}

// credentialJSONKeys lists the JSON names a credential struct owns, so
// persistedMetadata can keep them out of the host-managed map.
func credentialJSONKeys(own any) []string {
	t := reflect.TypeOf(own)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	keys := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		keys = append(keys, name)
	}
	return keys
}
