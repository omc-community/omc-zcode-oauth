package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestProjectKeyCopyForbiddenUsesAccessToken(t *testing.T) {
	c := credential{Site: "zai"}
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(r.URL, "/api_keys"):
			return jsonReply(`[{"name":"zcode-api-key","apiKey":"synthetic-id"}]`), nil
		case strings.Contains(r.URL, "/copy/"):
			return pluginapi.HTTPResponse{StatusCode: 403, Body: []byte(`{"code":403,"msg":"forbidden"}`)}, nil
		case strings.HasSuffix(r.URL, "/synthetic-id/access_tokens"):
			var body map[string]string
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			if r.Method != "POST" || r.Headers.Get("Authorization") != "Bearer synthetic-business" || body["clientType"] != "zcode" {
				t.Fatal("wrong token request")
			}
			return jsonReply(`{"enable":true,"accessToken":"synthetic-project-token","expiresIn":3600,"tokenType":"Bearer"}`), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request")
	}}
	key, err := apiKeyFor(sender, &c, "Bearer synthetic-business", "org", "project", false)
	if err != nil || key != "synthetic-project-token" || c.KeyID != "synthetic-id" || c.KeyExpires < time.Now().Unix()+3500 {
		t.Fatalf("project token lookup failed: %v", err)
	}
}

func TestExpiredProjectTokenRefreshIsCached(t *testing.T) {
	c := credential{Site: "zai", Business: "synthetic-refresh", KeyOrg: "org", KeyProject: "project", KeyID: "id", KeyExpires: 1}
	original := c
	calls := 0
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls++
		return jsonReply(`{"accessToken":"renewed","expiresIn":3600}`), nil
	}}
	if err := resolveProjectToken(sender, &c); err != nil {
		t.Fatal(err)
	}
	if err := resolveProjectToken(sender, &original); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || c.Key != "renewed" || original.Key != "renewed" {
		t.Fatal("refresh was not shared")
	}
}

func TestProjectTokenStallDoesNotBlockOtherCredentials(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	slowDone := make(chan error, 1)
	defer func() {
		close(release)
		if err := <-slowDone; err != nil {
			t.Error(err)
		}
	}()
	var calls atomic.Int32
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "/slow/") {
			if calls.Add(1) == 1 {
				close(started)
			}
			<-release
		}
		return jsonReply(`{"accessToken":"renewed","expiresIn":3600}`), nil
	}}
	credentialFor := func(id string) credential {
		return credential{Site: "zai", Business: "parallel-test", KeyOrg: "org", KeyProject: "project", KeyID: id, KeyExpires: 1}
	}
	go func() { c := credentialFor("slow"); slowDone <- resolveProjectToken(sender, &c) }()
	<-started
	fastDone := make(chan error, 1)
	go func() { c := credentialFor("fast"); fastDone <- resolveProjectToken(sender, &c) }()
	select {
	case err := <-fastDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("unrelated credential waited for stalled refresh")
	}
}

func TestConcurrentProjectTokenRefreshIsShared(t *testing.T) {
	var calls atomic.Int32
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls.Add(1)
		return jsonReply(`{"accessToken":"shared","expiresIn":3600}`), nil
	}}
	var workers sync.WaitGroup
	for range 10 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			c := credential{Site: "zai", Business: "concurrent-shared", KeyOrg: "org", KeyProject: "project", KeyID: "id", KeyExpires: 1}
			if err := resolveProjectToken(sender, &c); err != nil {
				t.Error(err)
			}
			if c.Key != "shared" {
				t.Error("wrong shared token")
			}
		}()
	}
	workers.Wait()
	if calls.Load() != 1 {
		t.Fatalf("refresh calls=%d want 1", calls.Load())
	}
}
