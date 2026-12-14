package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

const defaultProjectTokenRefreshLead int64 = 120

type projectToken struct {
	token       string
	expires     int64
	refreshLead int64
}

type projectTokenFlight struct {
	done  chan struct{}
	token projectToken
	err   error
}

var projectTokens = struct {
	sync.Mutex
	entries     map[string]projectToken
	invalidated map[string]string
	inFlight    map[string]*projectTokenFlight
}{
	entries:     make(map[string]projectToken),
	invalidated: make(map[string]string),
	inFlight:    make(map[string]*projectTokenFlight),
}

func projectTokenCacheKey(c credential) string {
	return c.Site + "\x00" + c.Business + "\x00" + c.KeyOrg + "\x00" + c.KeyProject + "\x00" + c.KeyID
}

func projectTokenRefreshLead(expiresIn int64) int64 {
	if expiresIn <= 0 {
		return 0
	}
	lead := expiresIn / 2
	if lead > defaultProjectTokenRefreshLead {
		return defaultProjectTokenRefreshLead
	}
	return lead
}

func invalidateProjectTokenCache(c credential) {
	if c.KeyID == "" {
		return
	}
	cacheKey := projectTokenCacheKey(c)
	projectTokens.Lock()
	delete(projectTokens.entries, cacheKey)
	if c.Key != "" {
		projectTokens.invalidated[cacheKey] = c.Key
	}
	projectTokens.Unlock()
}

func issueProjectToken(sender httpSender, c credential, extra http.Header) (string, int64, int64, error) {
	target := c.root() + "/api/biz/v1/organization/" + url.PathEscape(c.KeyOrg) + "/projects/" + url.PathEscape(c.KeyProject) + "/api_keys/" + url.PathEscape(c.KeyID) + "/access_tokens"
	auth := "Bearer " + strings.TrimPrefix(c.Business, "Bearer ")
	if extra == nil && c.Org != "" && c.Project != "" {
		extra = teamHeaders(c, c.Org, c.Project)
	}
	raw, err := apiCall(sender, "POST", target, auth, "", extra, map[string]string{"clientType": "zcode", "clientVersion": getConfig().AppVersion})
	if err != nil {
		return "", 0, 0, err
	}
	var data struct {
		Enable  *bool   `json:"enable"`
		Token   string  `json:"accessToken"`
		Expires float64 `json:"expiresIn"`
	}
	if json.Unmarshal(raw, &data) != nil || (data.Enable != nil && !*data.Enable) || data.Token == "" || data.Expires <= 0 {
		return "", 0, 0, fmt.Errorf("invalid or disabled project access token")
	}
	expiresIn := int64(data.Expires)
	if expiresIn <= 0 {
		return "", 0, 0, fmt.Errorf("invalid or disabled project access token")
	}
	return data.Token, time.Now().Unix() + expiresIn, projectTokenRefreshLead(expiresIn), nil
}

func resolveProjectToken(sender httpSender, c *credential) error {
	if c.KeyID == "" {
		return nil
	}
	if c.Business == "" || c.KeyOrg == "" || c.KeyProject == "" {
		return pluginabi.NewError("invalid_auth", "project token credential is incomplete; sign in again", http.StatusUnauthorized)
	}
	now := time.Now().Unix()
	cacheKey := projectTokenCacheKey(*c)
	projectTokens.Lock()
	if cached, ok := projectTokens.entries[cacheKey]; ok {
		if cached.token != "" && cached.expires > now+cached.refreshLead {
			projectTokens.Unlock()
			c.Key, c.KeyExpires = cached.token, cached.expires
			return nil
		}
	}
	// Only trust the persisted token when it has not been invalidated by an
	// upstream 401 and is still comfortably outside the default refresh window.
	if c.Key != "" && c.KeyExpires > now+defaultProjectTokenRefreshLead && projectTokens.invalidated[cacheKey] != c.Key {
		projectTokens.Unlock()
		return nil
	}
	if flight := projectTokens.inFlight[cacheKey]; flight != nil {
		projectTokens.Unlock()
		<-flight.done
		if flight.err != nil {
			return flight.err
		}
		c.Key, c.KeyExpires = flight.token.token, flight.token.expires
		return nil
	}
	flight := &projectTokenFlight{done: make(chan struct{})}
	projectTokens.inFlight[cacheKey] = flight
	projectTokens.Unlock()

	// Only callers for this credential share a refresh. Network I/O must not
	// hold the global cache lock and block unrelated accounts.
	var extra http.Header
	if c.Org != "" && c.Project != "" {
		extra = teamHeaders(*c, c.Org, c.Project)
	}
	token, expires, lead, err := issueProjectToken(sender, *c, extra)
	if err != nil {
		err = classifyProjectTokenError(err)
	}
	projectTokens.Lock()
	flight.token, flight.err = projectToken{token: token, expires: expires, refreshLead: lead}, err
	pruneNow := time.Now().Unix()
	for key, value := range projectTokens.entries {
		if value.expires <= pruneNow {
			delete(projectTokens.entries, key)
		}
	}
	if err == nil {
		projectTokens.entries[cacheKey] = flight.token
		if projectTokens.invalidated[cacheKey] != token {
			delete(projectTokens.invalidated, cacheKey)
		}
	}
	delete(projectTokens.inFlight, cacheKey)
	close(flight.done)
	projectTokens.Unlock()
	if err != nil {
		return err
	}
	c.Key, c.KeyExpires = token, expires
	return nil
}

func classifyProjectTokenError(err error) error {
	var p *pluginabi.Error
	if errors.As(err, &p) {
		return p
	}
	var upstream *apiError
	if errors.As(err, &upstream) {
		if upstream.Status == http.StatusUnauthorized || upstream.Status == http.StatusForbidden {
			return pluginabi.NewError("invalid_auth", fmt.Sprintf("refresh project access token failed: %s; sign in again", upstream.Error()), http.StatusUnauthorized)
		}
		if upstream.Status >= 400 && upstream.Status < 500 {
			return pluginabi.NewError("invalid_auth", fmt.Sprintf("refresh project access token rejected: %s", upstream.Error()), http.StatusUnauthorized)
		}
		return pluginabi.NewError("transport_error", fmt.Sprintf("refresh project access token failed: %s", upstream.Error()), http.StatusServiceUnavailable)
	}
	if strings.Contains(err.Error(), "invalid or disabled project access token") {
		return pluginabi.NewError("invalid_auth", "refresh project access token: "+err.Error(), http.StatusUnauthorized)
	}
	return pluginabi.NewError("transport_error", "refresh project access token failed: upstream transport unavailable", http.StatusServiceUnavailable)
}
