package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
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
	resolved, err := apiKeyFor(sender, c, "Bearer synthetic-business", "org", "project", false)
	if err != nil || resolved.Key != "synthetic-project-token" || resolved.KeyID != "synthetic-id" || resolved.Business != "Bearer synthetic-business" || resolved.KeyOrg != "org" || resolved.KeyProject != "project" || resolved.KeyExpires < time.Now().Unix()+3500 {
		t.Fatalf("project token lookup failed: resolved=%+v err=%v", resolved, err)
	}
	if c.Key != "" || c.KeyID != "" || c.Business != "" || c.KeyOrg != "" || c.KeyProject != "" || c.KeyExpires != 0 {
		t.Fatalf("apiKeyFor mutated caller credential: %+v", c)
	}
}

// Regression (P1-4): team project-token issuance and subsequent refresh must
// carry team organization/project headers.
func TestTeamProjectTokenIssueAndRefreshCarryTeamHeaders(t *testing.T) {
	c := credential{Site: "zai"}
	var issueHeaders, refreshHeaders http.Header
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(r.URL, "/api_keys"):
			return jsonReply(`[{"name":"zcode-team-api-key","apiKey":"team-key-id","keyType":"2"}]`), nil
		case strings.Contains(r.URL, "/copy/"):
			return pluginapi.HTTPResponse{StatusCode: 403, Body: []byte(`{"code":403,"msg":"forbidden"}`)}, nil
		case strings.HasSuffix(r.URL, "/team-key-id/access_tokens"):
			if issueHeaders == nil {
				issueHeaders = r.Headers.Clone()
				return jsonReply(`{"enable":true,"accessToken":"team-token-1","expiresIn":3600}`), nil
			}
			refreshHeaders = r.Headers.Clone()
			return jsonReply(`{"enable":true,"accessToken":"team-token-2","expiresIn":3600}`), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
	}}
	resolved, err := apiKeyFor(sender, c, "Bearer synthetic-team-biz", "team-org-1", "team-proj-1", true)
	if err != nil {
		t.Fatalf("team apiKeyFor failed: %v", err)
	}
	if issueHeaders.Get("Bigmodel-Organization") != "team-org-1" || issueHeaders.Get("Bigmodel-Project") != "team-proj-1" || issueHeaders.Get("Set-Language") == "" {
		t.Fatalf("team issueProjectToken missing team headers: %v", issueHeaders)
	}

	resolved.applyTo(&c)
	c.Org, c.Project = "team-org-1", "team-proj-1"
	c.KeyExpires = 1
	if err := resolveProjectToken(sender, &c); err != nil {
		t.Fatalf("team resolveProjectToken failed: %v", err)
	}
	if c.Key != "team-token-2" {
		t.Fatalf("refreshed team key = %q, want team-token-2", c.Key)
	}
	if refreshHeaders.Get("Bigmodel-Organization") != "team-org-1" || refreshHeaders.Get("Bigmodel-Project") != "team-proj-1" {
		t.Fatalf("team refresh missing team headers: %v", refreshHeaders)
	}
}

// Regression (P0-1): probing personal /copy/{id} -> 403 when the account has no
// valid personal subscription and falls back to gift-only must NEVER leak
// business/key_id/key_org/key_project/key_expires into the saved credential or
// hijack subsequent gift requests to the paid endpoint.
func TestChooseCredentialFallbackToGiftDoesNotPolluteCredential(t *testing.T) {
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/api/auth/z/login"):
			return jsonReply(`{"access_token":"sensitive-business-token"}`), nil
		case strings.Contains(r.URL, "/getCustomerInfo"):
			return jsonReply(`{"organizations":[{"organizationId":"org-p","organizationName":"默认机构","projects":[{"projectId":"proj-p","projectName":"默认项目","projectType":"1"}]}]}`), nil
		case strings.HasSuffix(r.URL, "/api_keys"):
			return jsonReply(`[{"name":"zcode-api-key","apiKey":"personal-key-id"}]`), nil
		case strings.Contains(r.URL, "/copy/personal-key-id"):
			return pluginapi.HTTPResponse{StatusCode: 403, Body: []byte(`{"code":403,"msg":"forbidden"}`)}, nil
		case strings.HasSuffix(r.URL, "/personal-key-id/access_tokens"):
			return jsonReply(`{"enable":true,"accessToken":"personal-temp-token","expiresIn":60}`), nil
		case strings.Contains(r.URL, "/api/biz/subscription/list"):
			return jsonReply(`[]`), nil
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(fixtureBalance(now)), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
	}}
	cred, err := chooseCredential(sender, "zai", "own", "site-token", "gift-jwt", "synthetic-device", "uid-gift")
	if err != nil {
		t.Fatalf("chooseCredential gift fallback failed: %v", err)
	}
	if cred.Key != "" || cred.Business != "" || cred.KeyID != "" || cred.KeyOrg != "" || cred.KeyProject != "" || cred.KeyExpires != 0 {
		t.Fatalf("gift credential polluted by personal probe: %+v", cred)
	}
	if cred.Plan != "Active" {
		t.Fatalf("gift plan = %q, want Active", cred.Plan)
	}

	// Verify subsequent inference stays strictly on the gift endpoint and never
	// refreshes a project token.
	setAuthDir(t.TempDir())
	execSender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "/access_tokens") {
			t.Fatalf("gift credential tried to refresh project token: %s", r.URL)
		}
		if strings.Contains(r.URL, "/billing/balance") {
			return jsonReply(fixtureBalance(now)), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
	}}
	plan, err := prepareRequest(pluginapi.ExecutorRequest{
		AuthID:      "gift-auth",
		Model:       "glm-5.3-flash",
		StorageJSON: storage(cred),
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	}, execSender)
	if err != nil {
		t.Fatalf("prepareRequest for gift credential failed: %v", err)
	}
	if !plan.Gift || !strings.Contains(plan.HTTP.URL, "/api/v1/zcode-plan/anthropic/v1/messages") {
		t.Fatalf("gift credential was hijacked to paid endpoint: gift=%v url=%s", plan.Gift, plan.HTTP.URL)
	}
}

// Regression (P0-1): when personal /copy/{id} returns 403 and token issuance
// fails (or personal has no valid subscription), falling back to a team
// permanent API key must keep ONLY the team permanent key and zero personal
// project-token fields so later requests never overwrite the team permanent key.
func TestChooseCredentialFallbackToTeamPermanentKeyNeverOverwritten(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/api/auth/z/login"):
			return jsonReply(`{"access_token":"biz-token"}`), nil
		case strings.Contains(r.URL, "/getCustomerInfo"):
			return jsonReply(`{"organizations":[{"organizationId":"org-p","organizationName":"默认机构","projects":[{"projectId":"proj-p","projectName":"默认项目","projectType":"1"}]},{"organizationId":"org-t","organizationName":"Team Org","projects":[{"projectId":"proj-t","projectName":"Team Proj","projectType":"2"}]}]}`), nil
		case strings.Contains(r.URL, "/projects/proj-p/api_keys/copy/"):
			return pluginapi.HTTPResponse{StatusCode: 403, Body: []byte(`{"code":403,"msg":"forbidden"}`)}, nil
		case strings.Contains(r.URL, "/projects/proj-p/api_keys/") && strings.HasSuffix(r.URL, "/access_tokens"):
			return pluginapi.HTTPResponse{StatusCode: 500, Body: []byte(`{"code":500,"msg":"boom"}`)}, nil
		case strings.HasSuffix(r.URL, "/projects/proj-p/api_keys"):
			return jsonReply(`[{"name":"zcode-api-key","apiKey":"personal-key-id"}]`), nil
		case strings.Contains(r.URL, "/querySubscribeDetail"):
			return jsonReply(`{"hasSubscription":true,"status":"EFFECTIVE","memberGrantStatus":"VALID","productName":"GLM Coding Team"}`), nil
		case strings.HasSuffix(r.URL, "/projects/proj-t/api_keys"):
			return jsonReply(`[{"name":"zcode-team-api-key","apiKey":"team-perm-id","keyType":"2"}]`), nil
		case strings.Contains(r.URL, "/projects/proj-t/api_keys/copy/team-perm-id"):
			return jsonReply(`{"secretKey":"team-perm-secret"}`), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
	}}
	cred, err := chooseCredential(sender, "zai", "own", "site-token", "jwt", "synthetic-device", "uid-team")
	if err != nil {
		t.Fatalf("chooseCredential team fallback failed: %v", err)
	}
	if cred.Key != "team-perm-id.team-perm-secret" || cred.Org != "org-t" || cred.Project != "proj-t" {
		t.Fatalf("wrong team credential: %+v", cred)
	}
	if cred.KeyID != "" || cred.Business != "" || cred.KeyOrg != "" || cred.KeyProject != "" || cred.KeyExpires != 0 {
		t.Fatalf("team permanent key polluted with personal project-token metadata: %+v", cred)
	}

	setAuthDir(t.TempDir())
	plan, err := prepareRequest(pluginapi.ExecutorRequest{
		AuthID:      "team-auth",
		Model:       "glm-5.3",
		StorageJSON: storage(cred),
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	}, &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatalf("permanent team key must not trigger upstream refresh: %s", r.URL)
		return pluginapi.HTTPResponse{}, nil
	}})
	if err != nil {
		t.Fatalf("prepareRequest failed: %v", err)
	}
	if plan.HTTP.Headers.Get("x-api-key") != "team-perm-id.team-perm-secret" {
		t.Fatalf("team permanent key overwritten: got %q", plan.HTTP.Headers.Get("x-api-key"))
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

// Regression (P2-3): empty c.Key with future KeyExpires must refresh, short TTL
// must not thrash on every call, and upstream 401 must invalidate the cache.
func TestProjectTokenCacheBoundaryShortTTLAnd401Invalidation(t *testing.T) {
	t.Run("empty key with future expiry still refreshes", func(t *testing.T) {
		calls := 0
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls++
			return jsonReply(`{"accessToken":"minted-for-empty","expiresIn":3600}`), nil
		}}
		c := credential{
			Site: "zai", Business: "empty-key-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "empty-key-id",
			Key: "", KeyExpires: time.Now().Unix() + 3600,
		}
		if err := resolveProjectToken(sender, &c); err != nil {
			t.Fatal(err)
		}
		if calls != 1 || c.Key != "minted-for-empty" {
			t.Fatalf("empty key was not refreshed: calls=%d key=%q", calls, c.Key)
		}
	})

	t.Run("short TTL uses half-TTL lead instead of thrashing", func(t *testing.T) {
		calls := 0
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			calls++
			return jsonReply(`{"accessToken":"short-lived","expiresIn":60}`), nil
		}}
		c1 := credential{Site: "zai", Business: "short-ttl-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "short-id", KeyExpires: 1}
		c2 := c1
		if err := resolveProjectToken(sender, &c1); err != nil {
			t.Fatal(err)
		}
		if err := resolveProjectToken(sender, &c2); err != nil {
			t.Fatal(err)
		}
		if calls != 1 || c2.Key != "short-lived" {
			t.Fatalf("short TTL thrashed refresh: calls=%d key=%q", calls, c2.Key)
		}
	})

	t.Run("upstream 401 invalidates project token cache for next request", func(t *testing.T) {
		setAuthDir(t.TempDir())
		var refreshCalls atomic.Int32
		var messageKeys []string
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.HasSuffix(r.URL, "/access_tokens") {
				n := refreshCalls.Add(1)
				return jsonReply(fmt.Sprintf(`{"accessToken":"token-%d","expiresIn":3600}`, n)), nil
			}
			if strings.HasSuffix(r.URL, "/v1/messages") {
				key := r.Headers.Get("x-api-key")
				messageKeys = append(messageKeys, key)
				if key == "token-1" {
					return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"error":{"type":"authentication_error","message":"revoked"}}`)}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"id":"msg_1","type":"message","content":[{"type":"text","text":"ok"}]}`)}, nil
			}
			return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
		}}
		cred := credential{
			Site: "zai", Device: "dev", Business: "inv-401-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "inv-401-id",
			Key: "token-1", KeyExpires: time.Now().Unix() + 3600,
		}
		req := pluginapi.ExecutorRequest{
			AuthID: "inv-401-auth", Model: "glm-5.3", StorageJSON: storage(cred),
			Payload: []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
		}
		// First call uses persisted token-1, receives 401, and invalidates token-1.
		if _, err := execute(req, sender); err == nil {
			t.Fatal("expected 401 error on first call")
		}
		// Second call with the same persisted StorageJSON must refresh and get token-1->token-2!
		// Wait: on refreshCalls==1 it returns token-1 which is invalidated; return token-2 on first refresh for clean assertion.
		if refreshCalls.Load() != 0 {
			t.Fatalf("unexpected refresh on initial non-expired call: %d", refreshCalls.Load())
		}
		// Seed refresh counter to 1 so next refresh yields token-2.
		refreshCalls.Store(1)
		resp, err := execute(req, sender)
		if err != nil {
			t.Fatalf("second execute after 401 invalidation failed: %v", err)
		}
		if len(resp.Payload) == 0 || refreshCalls.Load() != 2 {
			t.Fatalf("expected refresh after 401 invalidation: refreshes=%d", refreshCalls.Load())
		}
		if len(messageKeys) != 2 || messageKeys[0] != "token-1" || messageKeys[1] != "token-2" {
			t.Fatalf("message keys = %v, want [token-1 token-2]", messageKeys)
		}
	})

	t.Run("streaming upstream 401 invalidates project token cache", func(t *testing.T) {
		setAuthDir(t.TempDir())
		origDo, origRead, origClose := doHostStream, readStreamChunk, closeSourceStream
		t.Cleanup(func() {
			doHostStream, readStreamChunk, closeSourceStream = origDo, origRead, origClose
		})
		var streamKeys []string
		doHostStream = func(plan requestPlan, _ string) (hostStreamResponse, error) {
			key := plan.HTTP.Headers.Get("x-api-key")
			streamKeys = append(streamKeys, key)
			if key == "stream-token-1" {
				return hostStreamResponse{StatusCode: 401, Headers: http.Header{"Content-Type": {"application/json"}}, StreamID: "src-401"}, nil
			}
			return hostStreamResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, StreamID: "src-200"}, nil
		}
		readStreamChunk = func(id string) (hostReadResponse, error) {
			if id == "src-401" {
				return hostReadResponse{Payload: []byte(`{"error":{"type":"authentication_error"}}`), Done: true}, nil
			}
			return hostReadResponse{Payload: []byte(`{"id":"msg_s","type":"message","content":[{"type":"text","text":"ok"}]}`), Done: true}, nil
		}
		closeSourceStream = func(string) {}
		var refreshCalls atomic.Int32
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			refreshCalls.Add(1)
			return jsonReply(`{"accessToken":"stream-token-2","expiresIn":3600}`), nil
		}}
		cred := credential{
			Site: "zai", Device: "dev", Business: "stream-401-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "stream-401-id",
			Key: "stream-token-1", KeyExpires: time.Now().Unix() + 3600,
		}
		req := pluginapi.ExecutorRequest{
			AuthID: "stream-401-auth", Model: "glm-5.3", StorageJSON: storage(cred),
			Payload: []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
		}
		if _, err := executeStream(req, "cb", "target-1", sender); err == nil {
			t.Fatal("expected 401 on initial stream")
		}
		if _, err := executeStream(req, "cb", "target-2", sender); err != nil {
			t.Fatalf("second stream after 401 invalidation failed: %v", err)
		}
		if refreshCalls.Load() != 1 || len(streamKeys) != 2 || streamKeys[0] != "stream-token-1" || streamKeys[1] != "stream-token-2" {
			t.Fatalf("stream 401 invalidation failed: refreshes=%d keys=%v", refreshCalls.Load(), streamKeys)
		}
	})

	// Regression (P1-2a): persisted token A fails 401 -> refreshes B -> B fails
	// 401 while A is still within storage TTL -> next request must refresh C and
	// never reuse revoked stored token A.
	t.Run("revoked stored token A is not reused after refreshed token B also 401s", func(t *testing.T) {
		setAuthDir(t.TempDir())
		var refreshSeq atomic.Int32
		var sentKeys []string
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			if strings.HasSuffix(r.URL, "/access_tokens") {
				switch refreshSeq.Add(1) {
				case 1:
					return jsonReply(`{"accessToken":"token-B","expiresIn":3600}`), nil
				case 2:
					return jsonReply(`{"accessToken":"token-C","expiresIn":3600}`), nil
				default:
					return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected extra refresh")
				}
			}
			if strings.HasSuffix(r.URL, "/v1/messages") {
				key := r.Headers.Get("x-api-key")
				sentKeys = append(sentKeys, key)
				if key == "token-A" || key == "token-B" {
					return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"error":{"type":"authentication_error","message":"revoked"}}`)}, nil
				}
				return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"id":"msg_c","type":"message","content":[{"type":"text","text":"ok"}]}`)}, nil
			}
			return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request %s", r.URL)
		}}
		cred := credential{
			Site: "zai", Device: "dev", Business: "p1-2a-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "p1-2a-id",
			Key: "token-A", KeyExpires: time.Now().Unix() + 3600,
		}
		req := pluginapi.ExecutorRequest{
			AuthID: "p1-2a-auth", Model: "glm-5.3", StorageJSON: storage(cred),
			Payload: []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
		}
		if _, err := execute(req, sender); err == nil {
			t.Fatal("expected 401 for token-A")
		}
		if _, err := execute(req, sender); err == nil {
			t.Fatal("expected 401 for token-B")
		}
		if _, err := execute(req, sender); err != nil {
			t.Fatalf("expected success with token-C, got %v", err)
		}
		if refreshSeq.Load() != 2 || len(sentKeys) != 3 || sentKeys[0] != "token-A" || sentKeys[1] != "token-B" || sentKeys[2] != "token-C" {
			t.Fatalf("unexpected token sequence: refreshes=%d keys=%v", refreshSeq.Load(), sentKeys)
		}
	})

	// Regression (P1-2b): a delayed 401 from an older token A must NOT evict a
	// newer cached token B.
	t.Run("delayed 401 for old token A does not evict newer cached token B", func(t *testing.T) {
		var refreshCalls atomic.Int32
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			n := refreshCalls.Add(1)
			return jsonReply(fmt.Sprintf(`{"accessToken":"token-B-%d","expiresIn":3600}`, n)), nil
		}}
		stored := credential{
			Site: "zai", Device: "dev", Business: "p1-2b-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "p1-2b-id",
			Key: "token-A", KeyExpires: time.Now().Unix() + 3600,
		}
		// Refresh token-B-1 into the cache (simulating another request refreshing
		// while an older request using token-A was still in flight).
		expired := stored
		expired.KeyExpires = 1
		if err := resolveProjectToken(sender, &expired); err != nil {
			t.Fatal(err)
		}
		if expired.Key != "token-B-1" || refreshCalls.Load() != 1 {
			t.Fatalf("expected token-B-1 cached, got key=%q refreshes=%d", expired.Key, refreshCalls.Load())
		}
		// Delayed 401 arrives for token-A: must blacklist token-A without evicting token-B-1.
		invalidateProjectToken(stored, "token-A")

		next := stored
		if err := resolveProjectToken(sender, &next); err != nil {
			t.Fatal(err)
		}
		if next.Key != "token-B-1" || refreshCalls.Load() != 1 {
			t.Fatalf("delayed 401 for token-A evicted token-B-1: key=%q refreshes=%d", next.Key, refreshCalls.Load())
		}
	})

	t.Run("refresh reissuing an already-rejected token returns invalid_auth without caching it", func(t *testing.T) {
		var refreshCalls atomic.Int32
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			refreshCalls.Add(1)
			return jsonReply(`{"accessToken":"token-A","expiresIn":3600}`), nil
		}}
		stored := credential{
			Site: "zai", Device: "dev", Business: "reissue-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "reissue-id",
			Key: "token-A", KeyExpires: time.Now().Unix() + 3600,
		}
		invalidateProjectToken(stored, "token-A")

		next := stored
		err := resolveProjectToken(sender, &next)
		var perr *pluginabi.Error
		if !errors.As(err, &perr) || perr.HTTPStatus != http.StatusUnauthorized || perr.Code != "invalid_auth" {
			t.Fatalf("expected 401 invalid_auth when refresh returns rejected token-A, got %#v", err)
		}
		if refreshCalls.Load() != 1 {
			t.Fatalf("expected 1 refresh attempt, got %d", refreshCalls.Load())
		}
		// Ensure token-A was not placed back into the active cache.
		projectTokens.Lock()
		_, cached := projectTokens.entries[projectTokenCacheKey(stored)]
		stillRejected := isTokenRejectedLocked(projectTokenCacheKey(stored), "token-A", time.Now().Unix())
		projectTokens.Unlock()
		if cached {
			t.Fatal("rejected reissued token must not be cached")
		}
		if !stillRejected {
			t.Fatal("rejected token must remain in rejected set until expiry")
		}
	})

	// Regression (P2-1): streaming 401 (both initial executeStream and replay
	// openUpstreamStream) must invalidate the failed token BEFORE reading the
	// error body, so a transport failure during readWholeStream does not lose
	// invalidation.
	t.Run("streaming 401 invalidates token even when error body read fails", func(t *testing.T) {
		setAuthDir(t.TempDir())
		origDo, origRead, origClose := doHostStream, readStreamChunk, closeSourceStream
		t.Cleanup(func() {
			doHostStream, readStreamChunk, closeSourceStream = origDo, origRead, origClose
		})
		var refreshCalls atomic.Int32
		sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			n := refreshCalls.Add(1)
			return jsonReply(fmt.Sprintf(`{"accessToken":"stream-next-%d","expiresIn":3600}`, n)), nil
		}}

		// Initial executeStream path: 401 followed by stream read failure.
		doHostStream = func(plan requestPlan, _ string) (hostStreamResponse, error) {
			return hostStreamResponse{StatusCode: 401, Headers: http.Header{"Content-Type": {"application/json"}}, StreamID: "broken-401"}, nil
		}
		readStreamChunk = func(string) (hostReadResponse, error) {
			return hostReadResponse{}, fmt.Errorf("stream reset mid-body")
		}
		closeSourceStream = func(string) {}

		cred := credential{
			Site: "zai", Device: "dev", Business: "p2-1-biz", KeyOrg: "org", KeyProject: "proj", KeyID: "p2-1-id",
			Key: "stream-revoked-1", KeyExpires: time.Now().Unix() + 3600,
		}
		req := pluginapi.ExecutorRequest{
			AuthID: "p2-1-auth", Model: "glm-5.3", StorageJSON: storage(cred),
			Payload: []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
		}
		if _, err := executeStream(req, "cb", "target-1", sender); err == nil {
			t.Fatal("expected error when 401 body read fails")
		}
		// Next resolve must not reuse stream-revoked-1; it must mint stream-next-1.
		c2 := cred
		if err := resolveProjectToken(sender, &c2); err != nil {
			t.Fatal(err)
		}
		if c2.Key != "stream-next-1" || refreshCalls.Load() != 1 {
			t.Fatalf("executeStream 401 with read error failed to invalidate token: key=%q refreshes=%d", c2.Key, refreshCalls.Load())
		}

		// Replay openUpstreamStream path: 401 for stream-next-1 followed by body read failure.
		plan := requestPlan{Credential: c2, Token: c2.Key}
		if _, err := openUpstreamStream(plan, "cb"); err == nil {
			t.Fatal("expected error from openUpstreamStream on 401 body read failure")
		}
		c3 := cred
		if err := resolveProjectToken(sender, &c3); err != nil {
			t.Fatal(err)
		}
		if c3.Key != "stream-next-2" || refreshCalls.Load() != 2 {
			t.Fatalf("openUpstreamStream 401 with read error failed to invalidate token: key=%q refreshes=%d", c3.Key, refreshCalls.Load())
		}
	})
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

// Regression (P1-1): blocked 3012 accounts must fail closed BEFORE attempting
// any project access token refresh.
func TestBlockedAccountNeverRefreshesProjectToken(t *testing.T) {
	setAuthDir(t.TempDir())
	cred := credential{
		Site: "zai", UID: "blocked-risk-uid", Device: "dev",
		Key: "expired-token", KeyID: "blocked-key-id", KeyOrg: "org", KeyProject: "proj", KeyExpires: 1,
		Business: "Bearer biz-token",
	}
	if err := blockAccount(cred, "blocked-auth"); err != nil {
		t.Fatal(err)
	}
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatalf("blocked account must never send upstream HTTP request: %s", r.URL)
		return pluginapi.HTTPResponse{}, nil
	}}
	_, err := prepareRequest(pluginapi.ExecutorRequest{
		AuthID:      "blocked-auth",
		Model:       "glm-5.3",
		StorageJSON: storage(cred),
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	}, sender)
	var perr *pluginabi.Error
	if !errors.As(err, &perr) || perr.Code != "force_cooldown" || perr.HTTPStatus != 403 {
		t.Fatalf("expected force_cooldown 403, got %v", err)
	}
}

// Regression (P0-2): project token refresh failures in executor.execute must
// return semantic *pluginabi.Error values through the C ABI boundary rather
// than being swallowed into HTTP 500 plugin_error.
func TestExecutorProjectTokenErrorsPreserveCABISemantics(t *testing.T) {
	setAuthDir(t.TempDir())
	orig := makeSender
	t.Cleanup(func() { makeSender = orig })

	cases := []struct {
		name       string
		cred       credential
		reply      func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
		wantCode   string
		wantStatus int
	}{
		{
			name: "missing business token returns 401 invalid_auth",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "missing-biz", KeyOrg: "org", KeyProject: "proj", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				t.Fatal("incomplete credential should not call upstream")
				return pluginapi.HTTPResponse{}, nil
			},
			wantCode: "invalid_auth", wantStatus: 401,
		},
		{
			name: "upstream 401 returns 401 invalid_auth",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-401", KeyOrg: "org", KeyProject: "proj", Business: "biz-401", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 401, Body: []byte(`{"code":401,"msg":"expired session"}`)}, nil
			},
			wantCode: "invalid_auth", wantStatus: 401,
		},
		{
			name: "upstream 403 returns 401 invalid_auth",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-403", KeyOrg: "org", KeyProject: "proj", Business: "biz-403", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 403, Body: []byte(`{"code":403,"msg":"denied"}`)}, nil
			},
			wantCode: "invalid_auth", wantStatus: 401,
		},
		{
			name: "upstream 429 returns 429 rate_limited",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-429", KeyOrg: "org", KeyProject: "proj", Business: "biz-429", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 429, Body: []byte(`{"code":429,"msg":"too many requests"}`)}, nil
			},
			wantCode: "rate_limited", wantStatus: 429,
		},
		{
			name: "upstream 408 returns 503 transport_error",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-408", KeyOrg: "org", KeyProject: "proj", Business: "biz-408", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 408, Body: []byte(`{"code":408,"msg":"request timeout"}`)}, nil
			},
			wantCode: "transport_error", wantStatus: 503,
		},
		{
			name: "upstream 400 returns 502 upstream_error",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-400", KeyOrg: "org", KeyProject: "proj", Business: "biz-400", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 400, Body: []byte(`{"code":400,"msg":"bad request"}`)}, nil
			},
			wantCode: "upstream_error", wantStatus: 502,
		},
		{
			name: "upstream 500 returns 503 transport_error",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-500", KeyOrg: "org", KeyProject: "proj", Business: "biz-500", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 500, Body: []byte(`{"code":500,"msg":"internal error"}`)}, nil
			},
			wantCode: "transport_error", wantStatus: 503,
		},
		{
			name: "upstream 503 returns 503 transport_error",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-503", KeyOrg: "org", KeyProject: "proj", Business: "biz-503", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: 503, Body: []byte(`{"code":503,"msg":"down"}`)}, nil
			},
			wantCode: "transport_error", wantStatus: 503,
		},
		{
			name: "network error returns 503 transport_error",
			cred: credential{Site: "zai", Device: "dev", Key: "old", KeyID: "abi-net", KeyOrg: "org", KeyProject: "proj", Business: "biz-net", KeyExpires: 1},
			reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{}, fmt.Errorf("upstream transport failed")
			},
			wantCode: "transport_error", wantStatus: 503,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			makeSender = func(string) httpSender { return &fakeSender{reply: tc.reply} }
			raw, _ := json.Marshal(rpcExecution{
				ExecutorRequest: pluginapi.ExecutorRequest{
					AuthID: "auth-" + tc.cred.KeyID, Model: "glm-5.3", StorageJSON: storage(tc.cred),
					Payload: []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
				},
			})
			env := callPluginEnvelope("executor.execute", raw)
			if env.OK || env.Error == nil {
				t.Fatalf("expected error envelope, got %+v", env)
			}
			if env.Error.Code != tc.wantCode || env.Error.HTTPStatus != tc.wantStatus {
				t.Fatalf("got code=%q status=%d msg=%q, want code=%q status=%d", env.Error.Code, env.Error.HTTPStatus, env.Error.Message, tc.wantCode, tc.wantStatus)
			}
		})
	}
}
