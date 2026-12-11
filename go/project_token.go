package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

type projectToken struct {
	token   string
	expires int64
}

type projectTokenFlight struct {
	done  chan struct{}
	token projectToken
	err   error
}

var projectTokens = struct {
	sync.Mutex
	entries  map[string]projectToken
	inFlight map[string]*projectTokenFlight
}{entries: make(map[string]projectToken), inFlight: make(map[string]*projectTokenFlight)}

func issueProjectToken(sender httpSender, c credential) (string, int64, error) {
	target := c.root() + "/api/biz/v1/organization/" + url.PathEscape(c.KeyOrg) + "/projects/" + url.PathEscape(c.KeyProject) + "/api_keys/" + url.PathEscape(c.KeyID) + "/access_tokens"
	auth := "Bearer " + strings.TrimPrefix(c.Business, "Bearer ")
	raw, err := apiCall(sender, "POST", target, auth, "", nil, map[string]string{"clientType": "zcode", "clientVersion": getConfig().AppVersion})
	if err != nil {
		return "", 0, err
	}
	var data struct {
		Enable  *bool   `json:"enable"`
		Token   string  `json:"accessToken"`
		Expires float64 `json:"expiresIn"`
	}
	if json.Unmarshal(raw, &data) != nil || (data.Enable != nil && !*data.Enable) || data.Token == "" || data.Expires <= 0 {
		return "", 0, fmt.Errorf("invalid or disabled project access token")
	}
	return data.Token, time.Now().Unix() + int64(data.Expires), nil
}

func resolveProjectToken(sender httpSender, c *credential) error {
	if c.KeyID == "" {
		return nil
	}
	if c.Business == "" || c.KeyOrg == "" || c.KeyProject == "" {
		return fmt.Errorf("project token credential is incomplete; sign in again")
	}
	if c.KeyExpires > time.Now().Unix()+120 {
		return nil
	}
	cacheKey := c.Site + "\x00" + c.Business + "\x00" + c.KeyOrg + "\x00" + c.KeyProject + "\x00" + c.KeyID
	projectTokens.Lock()
	if cached, ok := projectTokens.entries[cacheKey]; ok && cached.expires > time.Now().Unix()+120 {
		projectTokens.Unlock()
		c.Key, c.KeyExpires = cached.token, cached.expires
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
	token, expires, err := issueProjectToken(sender, *c)
	if err != nil {
		err = fmt.Errorf("refresh project access token: %w", err)
	}
	projectTokens.Lock()
	flight.token, flight.err = projectToken{token: token, expires: expires}, err
	for key, value := range projectTokens.entries {
		if value.expires <= time.Now().Unix() {
			delete(projectTokens.entries, key)
		}
	}
	if err == nil {
		projectTokens.entries[cacheKey] = flight.token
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
