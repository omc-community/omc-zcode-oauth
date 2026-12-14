package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type fakeSender struct {
	mu       sync.Mutex
	requests []pluginapi.HTTPRequest
	reply    func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error)
}

func (f *fakeSender) Do(req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()
	return f.reply(req)
}
func jsonReply(data string) pluginapi.HTTPResponse {
	return pluginapi.HTTPResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"code":0,"data":` + data + `}`)}
}
func storage(c credential) []byte { b, _ := json.Marshal(c); return b }
func fixtureBalance(now int64) string {
	return fmt.Sprintf(`{"server_time":%d,"plans":[{"plan_id":"p1","user_plan_id":"u1","name":"Active","status":"active","starts_at":%d,"ends_at":%d},{"plan_id":"p2","user_plan_id":"u2","name":"Tomorrow","status":"active","starts_at":%d,"ends_at":%d}],"balances":[{"plan_id":"p1","user_plan_id":"u1","entitlement_id":"a","capabilities":["model:GLM-5.3-Flash"],"total_units":100,"used_units":25,"remaining_units":75,"expires_at":%d},{"plan_id":"p2","user_plan_id":"u2","capabilities":["model:GLM-5.2"],"total_units":50,"remaining_units":50,"expires_at":%d}]}`, now, now-60, now+3600, now+300, now+7200, now+3600, now+7200)
}
func osStatMode(path string) (os.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return info.Mode().Perm(), nil
}

func TestEmbeddedPromptHashes(t *testing.T) {
	cases := map[string]struct{ text, want string }{
		"cli":       {prompt.CliPrefix, "7779642ea44a4696"},
		"identity":  {prompt.Identity, "00cdd3396071ffbf"},
		"dynamic0":  {prompt.DynamicSections[0], "7d843753f3adae93"},
		"dynamic1":  {prompt.DynamicSections[1], "406a0480d88086cd"},
		"dynamic2":  {prompt.DynamicSections[2], "1e5fddd219170280"},
		"dynamic3":  {prompt.DynamicSections[3], "6725e50b481e213a"},
		"untrusted": {prompt.Environment.UntrustedLine, "2eb4e85cb1768f1b"},
	}
	for name, c := range cases {
		sum := sha256.Sum256([]byte(c.text))
		if got := hex.EncodeToString(sum[:8]); got != c.want {
			t.Errorf("%s hash %s != %s", name, got, c.want)
		}
	}
}
func TestEncryptedStateAcrossCallsAndTampering(t *testing.T) {
	dir := t.TempDir()
	key, err := loadStateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := newNonce()
	bearer := bytes.Repeat([]byte{0x2a}, 32)
	s := loginState{FlowID: "0123456789abcdef0123456789abcdef", Site: "bigmodel", Mode: "team", Expires: time.Now().Add(time.Minute).Unix(), Interval: 2, Nonce: nonce, Bearer: bearer}
	encoded, err := sealState(key, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 128 {
		t.Fatalf("state length=%d", len(encoded))
	}
	if strings.Contains(encoded, hex.EncodeToString(bearer)) {
		t.Fatal("state exposes bearer")
	}
	key2, err := loadStateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	round, err := openState(key2, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if round.FlowID != s.FlowID || round.Site != s.Site || round.Mode != s.Mode || !bytes.Equal(round.Bearer, bearer) {
		t.Fatal("state did not round-trip")
	}
	modified := []byte(encoded)
	if modified[10] == 'A' {
		modified[10] = 'B'
	} else {
		modified[10] = 'A'
	}
	if _, err = openState(key2, string(modified)); err == nil {
		t.Fatal("tampered state accepted")
	}
	if info, err := osStatMode(filepath.Join(dir, ".zcode-oauth-state.key")); err != nil || info&0077 != 0 {
		t.Fatalf("state key permissions=%o err=%v", info, err)
	}
}
func TestStartAndPollOAuth(t *testing.T) {
	now := time.Now().Unix()
	authorize := vendorAuthorizeURLForTest("bigmodel")
	var initBearer, initDevice string
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.HasSuffix(r.URL, "/oauth/cli/init"):
			initBearer = r.Headers.Get("Authorization")
			initDevice = r.Headers.Get("X-Device-Mid")
			return jsonReply(fmt.Sprintf(`{"flow_id":"0123456789abcdef0123456789abcdef","authorize_url":%q,"poll_interval_sec":2,"expires_at":%d}`, authorize, now+300)), nil
		case strings.Contains(r.URL, "/oauth/cli/poll/"):
			if r.Headers.Get("Authorization") != initBearer || r.Headers.Get("X-Device-Mid") != initDevice {
				t.Error("poll identity changed")
			}
			return jsonReply(`{"status":"pending"}`), nil
		default:
			t.Errorf("unexpected URL %s", r.URL)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	dir := t.TempDir()
	start, err := startLogin(pluginapi.AuthLoginStartRequest{Host: pluginapi.HostConfigSummary{AuthDir: dir}, Metadata: map[string]any{"site": "bigmodel", "mode": "team"}}, sender)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	back, err := url.Parse(u.Query().Get("redirect"))
	if err != nil || back.String() != zcodeRoot+"/api/v1/oauth/cli/callback/bigmodel" || u.Query().Get("state") != "synthetic-vendor-state" {
		t.Fatal("CLI callback or provider state changed")
	}
	if !strings.HasPrefix(initBearer, "Bearer ") || len(initBearer) != 71 || !uuidPattern.MatchString(initDevice) {
		t.Fatal("invalid login identity")
	}
	poll, err := pollLogin(pluginapi.AuthLoginPollRequest{Host: pluginapi.HostConfigSummary{AuthDir: dir}, State: start.State}, sender)
	if err != nil || poll.Status != pluginapi.AuthLoginStatusPending {
		t.Fatalf("poll status %q err %v", poll.Status, err)
	}
}
func TestConfigValidatesPublicBaseURL(t *testing.T) {
	t.Cleanup(func() {
		if err := configure(nil); err != nil {
			t.Fatal(err)
		}
	})
	if err := configure([]byte("public_base_url: https://cpa.example.com/cpa\n")); err != nil {
		t.Fatal(err)
	}
	if got := getConfig().PublicBaseURL; got != "https://cpa.example.com/cpa" {
		t.Fatalf("public_base_url = %q", got)
	}
	for _, raw := range []string{"public_base_url: cpa.example.com\n", "public_base_url: ftp://cpa.example.com\n", "public_base_url: https://\n"} {
		if err := configure([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid configuration %q", raw)
		}
	}
}

func TestNativeLoginSitePrecedence(t *testing.T) {
	t.Cleanup(func() {
		if err := configure(nil); err != nil {
			t.Fatal(err)
		}
	})
	now := time.Now().Unix()
	for _, tc := range []struct {
		name                                   string
		site, metadata, wantProvider, wantHost string
	}{
		{"configured zai goes straight to the vendor", "zai", "", "zai", "chat.z.ai"},
		{"configured bigmodel goes straight to the vendor", "bigmodel", "", "bigmodel", "bigmodel.cn"},
		{"request metadata overrides the configured site", "bigmodel", "zai", "zai", "chat.z.ai"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := configure([]byte("site: " + tc.site + "\n")); err != nil {
				t.Fatal(err)
			}
			var initProvider string
			sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				if !strings.HasSuffix(r.URL, "/oauth/cli/init") {
					t.Fatalf("unexpected URL %s", r.URL)
				}
				var body map[string]string
				if err := json.Unmarshal(r.Body, &body); err != nil {
					t.Fatal(err)
				}
				initProvider = body["provider"]
				authorize := "https://chat.z.ai/api/oauth/authorize?client_id=c1&state=old"
				if body["provider"] == "bigmodel" {
					authorize = "https://bigmodel.cn/login?appId=zcode&state=old"
				}
				return jsonReply(fmt.Sprintf(`{"flow_id":"0123456789abcdef0123456789abcdef","authorize_url":%q,"poll_interval_sec":2,"expires_at":%d}`, authorize, now+300)), nil
			}}
			metadata := map[string]any{}
			if tc.metadata != "" {
				metadata["site"] = tc.metadata
			}
			start, err := startLogin(pluginapi.AuthLoginStartRequest{Host: pluginapi.HostConfigSummary{AuthDir: t.TempDir()}, Metadata: metadata}, sender)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(start.URL)
			if err != nil {
				t.Fatal(err)
			}
			if u.Host != tc.wantHost || initProvider != tc.wantProvider {
				t.Fatalf("login URL host = %q provider = %q, want host %q provider %q", u.Host, initProvider, tc.wantHost, tc.wantProvider)
			}
			if start.State == "" {
				t.Fatal("missing login state")
			}
		})
	}
}

func TestConfigValidatesSite(t *testing.T) {
	t.Cleanup(func() {
		if err := configure(nil); err != nil {
			t.Fatal(err)
		}
	})
	for _, raw := range []string{"site: zai\n", "site: BigModel\n", "site: auto\n", "site:\n"} {
		if err := configure([]byte(raw)); err != nil {
			t.Fatalf("rejected %q: %v", raw, err)
		}
	}
	if got := getConfig().Site; got != "zai" {
		t.Fatalf("empty or auto site should fall back to zai, got %q", got)
	}
	for _, raw := range []string{"site: z.ai\n", "site: both\n"} {
		if err := configure([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid %q", raw)
		}
	}
}

func TestModelIDsAreLowercaseForRouting(t *testing.T) {
	catalogCache.Lock()
	catalogCache.value = nil
	catalogCache.at = time.Time{}
	catalogCache.Unlock()
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"builtin_provider_config_json":"https://config.example.test/builtin.json"}}`), nil
		case strings.Contains(r.URL, "config.example.test"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"config":{"providerConfigRules":{"providerRules":[{"providerId":"account:zai-individual-coding-plan","builtinModelIds":["GLM-5.3-Flash","GLM-5-Turbo"]}]},"modelConfigRules":{"modelRules":[]}}}`)}, nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(fixtureBalance(now)), nil
		default:
			t.Fatalf("unexpected model endpoint")
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	c := credential{Site: "zai", Key: "key", JWT: "jwt", Device: "device"}
	response, err := modelsForAuth(pluginapi.AuthModelRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Models) == 0 {
		t.Fatal("no models discovered")
	}
	for _, m := range response.Models {
		if m.ID != strings.ToLower(m.ID) {
			t.Errorf("model ID %q is not lowercase; a lowercase request cannot route to it", m.ID)
		}
		if strings.TrimSpace(m.DisplayName) == "" {
			t.Errorf("model %q lost its display name", m.ID)
		}
	}
}

func TestGiftOnlyModelsListOnlyUsableBuckets(t *testing.T) {
	catalogCache.Lock()
	catalogCache.value = nil
	catalogCache.at = time.Time{}
	catalogCache.Unlock()
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"builtin_provider_config_json":"https://config.example.test/builtin.json"}}`), nil
		case strings.Contains(r.URL, "config.example.test"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"config":{"providerConfigRules":{"providerRules":[{"providerId":"account:zai-start-plan","builtinModelIds":["GLM-5.3-Flash","GLM-5.2","GLM-5-Turbo"]}]},"modelConfigRules":{"modelRules":[{"modelMatch":"GLM-5.3-Flash","config":{"properties":{"contextWindow":900000}}}]}}}`)}, nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(fixtureBalance(now)), nil
		default:
			t.Fatalf("unexpected model endpoint")
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	c := credential{Site: "zai", Key: "", JWT: "jwt", Device: "device"}
	response, err := modelsForAuth(pluginapi.AuthModelRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture holds one active bucket (GLM-5.3-Flash) and one future bucket
	// (GLM-5.2), so a gift-only credential may only advertise the active model.
	if len(response.Models) != 1 {
		t.Fatalf("gift-only models = %v, want only the active bucket model", response.Models)
	}
	if got := response.Models[0]; got.ID != "glm-5.3-flash" || got.DisplayName != "GLM-5.3-Flash" || got.ContextLength != 900000 {
		t.Fatalf("gift-only model = %+v", got)
	}
}

func TestStreamReplaysUpstreamClosedBeforeFirstPayload(t *testing.T) {
	oldWait := waitFunc
	oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
	defer func() {
		waitFunc = oldWait
		readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
	}()
	waitFunc = func(time.Duration) {}
	closeSourceStream = func(string) {}
	closeTargetStream = func(string, error) {}

	reads := map[string][]hostReadResponse{
		"1": {{Done: true}},
		"2": {{Payload: []byte("data: one\n")}, {Payload: []byte("data: two\n")}, {Done: true}},
	}
	var opened int
	var emitted [][]byte
	readStreamChunk = func(id string) (hostReadResponse, error) {
		queue := reads[id]
		if len(queue) == 0 {
			t.Fatalf("unexpected read on stream %s", id)
		}
		reads[id] = queue[1:]
		return queue[0], nil
	}
	emitStreamChunk = func(_ string, payload []byte) error {
		emitted = append(emitted, append([]byte(nil), payload...))
		return nil
	}
	openSourceStream = func(plan requestPlan, callbackID string) (string, error) {
		opened++
		if plan.HTTP.URL != "https://example.test/v1/messages" || callbackID != "cb" {
			t.Fatalf("replay lost the request: %q %q", plan.HTTP.URL, callbackID)
		}
		return "2", nil
	}
	released := false
	forwardStream("1", "target", requestPlan{HTTP: pluginapi.HTTPRequest{URL: "https://example.test/v1/messages"}}, "cb", false, func() { released = true })

	if opened != 1 {
		t.Fatalf("replays = %d, want 1", opened)
	}
	if len(emitted) != 2 || string(emitted[0]) != "data: one\n" || string(emitted[1]) != "data: two\n" {
		t.Fatalf("emitted = %q", emitted)
	}
	if !released {
		t.Fatal("credential slot was not released")
	}
}

func TestStreamNeverReplaysAfterPayload(t *testing.T) {
	oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
	defer func() {
		readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
	}()
	closeSourceStream = func(string) {}
	closeTargetStream = func(string, error) {}
	reads := 0
	readStreamChunk = func(string) (hostReadResponse, error) {
		reads++
		if reads == 1 {
			return hostReadResponse{Payload: []byte("data: one\n")}, nil
		}
		return hostReadResponse{}, errors.New("upstream stream failed")
	}
	emitStreamChunk = func(string, []byte) error { return nil }
	openSourceStream = func(requestPlan, string) (string, error) {
		t.Fatal("stream must not be replayed after a payload reached the client")
		return "", nil
	}
	forwardStream("1", "target", requestPlan{}, "cb", false, func() {})
	if reads != 2 {
		t.Fatalf("reads = %d, want 2", reads)
	}
}

func TestStreamGivesUpAfterBoundedEmptyReplays(t *testing.T) {
	oldWait := waitFunc
	oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
	defer func() {
		waitFunc = oldWait
		readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
	}()
	waitFunc = func(time.Duration) {}
	closeSourceStream = func(string) {}
	closeTargetStream = func(string, error) {}
	readStreamChunk = func(string) (hostReadResponse, error) {
		return hostReadResponse{Done: true}, nil
	}
	emitStreamChunk = func(string, []byte) error { return nil }
	opened := 0
	openSourceStream = func(requestPlan, string) (string, error) {
		opened++
		return "next", nil
	}
	forwardStream("1", "target", requestPlan{}, "cb", false, func() {})
	if opened != len(emptyStreamWaits) {
		t.Fatalf("replays = %d, want %d", opened, len(emptyStreamWaits))
	}
}

func TestStreamFramerEmitsOneDataFramePerEvent(t *testing.T) {
	framer := streamFramer{dataOnly: true}
	// The vendor sends several events per read and splits them at arbitrary byte
	// offsets, while the host converter only accepts one `data:` payload per chunk.
	upstream := []string{
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\nevent: ping\ndata: {\"ty",
		"pe\":\"ping\"}\n\nevent: content_block_delta\ndata: {\"type\":\"content_block_delta\"}\n\n",
	}
	var frames [][]byte
	for _, chunk := range upstream {
		frames = append(frames, framer.next([]byte(chunk))...)
	}
	want := []string{
		"data: {\"type\":\"message_start\"}\n\n",
		"data: {\"type\":\"ping\"}\n\n",
		"data: {\"type\":\"content_block_delta\"}\n\n",
	}
	if len(frames) != len(want) {
		t.Fatalf("frames = %q, want %d frames", frames, len(want))
	}
	for i, frame := range frames {
		if string(frame) != want[i] {
			t.Fatalf("frame %d = %q, want %q", i, frame, want[i])
		}
	}
}

func TestStreamFramerFlushesTrailingEventAndSkipsEmptyData(t *testing.T) {
	framer := streamFramer{dataOnly: true}
	if got := framer.next([]byte("event: ping\ndata: {\"type\":\"ping\"}")); len(got) != 0 {
		t.Fatalf("incomplete event produced frames %q", got)
	}
	flush := framer.flush()
	if len(flush) != 1 || string(flush[0]) != "data: {\"type\":\"ping\"}\n\n" {
		t.Fatalf("flush = %q", flush)
	}
	empty := streamFramer{dataOnly: true}
	if got := empty.next([]byte("event: ping\n\n")); len(got) != 0 {
		t.Fatalf("event without data produced frames %q", got)
	}
}

func TestStreamFramerKeepsClaudeFramesUntouched(t *testing.T) {
	framer := streamFramer{}
	chunk := []byte("event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
	frames := framer.next(chunk)
	if len(frames) != 1 || string(frames[0]) != string(chunk) {
		t.Fatalf("claude frames = %q", frames)
	}
	for _, tc := range []struct {
		path, source string
		want         bool
	}{
		{"/v1/messages", "claude", false},
		{"/v1/messages?beta=1", "claude", false},
		{"/v1/chat/completions", "claude", true},
		{"/v1/responses", "claude", true},
		{"/v1beta/models/x:streamGenerateContent", "claude", true},
		{"", "claude", false},
		{"", "openai", true},
	} {
		meta := map[string]any{}
		if tc.path != "" {
			meta["request_path"] = tc.path
		}
		req := pluginapi.ExecutorRequest{Metadata: meta, SourceFormat: tc.source}
		if got := dataFramedChunks(req); got != tc.want {
			t.Fatalf("dataFramedChunks(path=%q source=%q) = %v, want %v", tc.path, tc.source, got, tc.want)
		}
	}
}

func TestStreamDataFramingReachesOpenAIConverter(t *testing.T) {
	// A converter-side regression guard: the frames this plugin emits for a
	// non-Claude client must start at byte zero with "data:" and hold one event.
	framer := streamFramer{dataOnly: true}
	frames := framer.next([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n"))
	if len(frames) != 1 {
		t.Fatalf("frames = %q", frames)
	}
	frame := frames[0]
	if !bytes.HasPrefix(frame, []byte("data:")) {
		t.Fatalf("frame %q does not start with the data tag", frame)
	}
	if !json.Valid(bytes.TrimSpace(frame[len("data:"):])) {
		t.Fatalf("frame payload %q is not one JSON event", frame[len("data:"):])
	}
}

func TestPollStatusClassification(t *testing.T) {
	dir := t.TempDir()
	key, _ := loadStateKey(dir)
	nonce, _ := newNonce()
	state, _ := sealState(key, loginState{FlowID: "0123456789abcdef0123456789abcdef", Site: "zai", Mode: "own", Expires: time.Now().Add(time.Minute).Unix(), Nonce: nonce, Bearer: bytes.Repeat([]byte{1}, 32)})
	for _, tc := range []struct {
		status int
		want   pluginapi.AuthLoginStatus
	}{{408, pluginapi.AuthLoginStatusPending}, {429, pluginapi.AuthLoginStatusPending}, {500, pluginapi.AuthLoginStatusPending}, {403, pluginapi.AuthLoginStatusError}} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			sender := &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				return pluginapi.HTTPResponse{StatusCode: tc.status, Body: []byte(`{"code":1}`)}, nil
			}}
			got, err := pollLogin(pluginapi.AuthLoginPollRequest{Host: pluginapi.HostConfigSummary{AuthDir: dir}, State: state}, sender)
			if err != nil || got.Status != tc.want {
				t.Fatalf("status %q err %v", got.Status, err)
			}
		})
	}
}
func TestGiftEligibility(t *testing.T) {
	now := time.Now().Unix()
	var b balanceData
	if err := json.Unmarshal([]byte(fixtureBalance(now)), &b); err != nil {
		t.Fatal(err)
	}
	if !giftHasModel(b, "glm-5.3-flash") {
		t.Error("active bucket not eligible")
	}
	if giftHasModel(b, "GLM-5.2") {
		t.Error("future plan was eligible")
	}
	b.Balances[0].Remaining = number{}
	b.Balances[0].Used = number{}
	if !giftHasModel(b, "GLM-5.3-Flash") {
		t.Error("missing remaining should be unknown")
	}
	b.Balances[0].Used = number{Value: 100, Known: true}
	if giftHasModel(b, "GLM-5.3-Flash") {
		t.Error("spent bucket was eligible")
	}
	b.Plans[0].Starts = number{}
	b.Balances[0].Used = number{}
	if giftHasModel(b, "GLM-5.3-Flash") {
		t.Error("plan with unknown start was eligible")
	}
}
func TestGiftRequestWrapperAndPaidRoute(t *testing.T) {
	setAuthDir(t.TempDir())
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "billing/balance") {
			return jsonReply(fixtureBalance(now)), nil
		}
		t.Fatalf("unexpected upstream call")
		return pluginapi.HTTPResponse{}, nil
	}}
	c := credential{Site: "bigmodel", JWT: "session.fake", Device: "00000000-0000-4000-8000-000000000001", UID: "uid"}
	payload := []byte(`{"model":"GLM-5.3-Flash","system":[{"type":"text","text":"agent rules"}],"messages":[{"role":"user","content":[{"type":"text","text":"hello","cache_control":{"type":"ephemeral"}},{"type":"text","text":"last"}]}],"tools":[{"name":"Bash","cache_control":{"type":"ephemeral"}}],"max_tokens":100}`)
	req := pluginapi.ExecutorRequest{AuthID: "fixture", Model: "glm-5.3-flash", Payload: payload, StorageJSON: storage(c), Headers: http.Header{"Anthropic-Beta": {"bad"}, "X-Session-Id": {"conversation"}}, Query: url.Values{"beta": {"true"}}}
	plan, err := prepareRequest(req, sender)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Gift || plan.HTTP.URL != zcodeRoot+"/api/v1/zcode-plan/anthropic/v1/messages" || strings.Contains(plan.HTTP.URL, "?") {
		t.Fatalf("bad gift route")
	}
	if plan.HTTP.Headers.Get("Anthropic-Beta") != "" || plan.HTTP.Headers.Get("X-Query-Id") == "" || len(plan.HTTP.Headers) != 20 {
		t.Fatalf("gift headers count=%d leaked_beta=%v query_id=%q", len(plan.HTTP.Headers), plan.HTTP.Headers.Get("Anthropic-Beta") != "", plan.HTTP.Headers.Get("X-Query-Id"))
	}
	var body map[string]any
	if json.Unmarshal(plan.HTTP.Body, &body) != nil {
		t.Fatal("invalid body")
	}
	if body["model"] != "GLM-5.3-Flash" || plan.Model != "GLM-5.3-Flash" {
		t.Fatalf("gift model = %v plan.Model = %q, want canonical GLM-5.3-Flash", body["model"], plan.Model)
	}
	system := body["system"].([]any)
	if _, cached := asMap(system[0])["cache_control"]; cached {
		t.Fatal("cli prefix must not carry cache_control in v4")
	}
	if len(system) != 3 || asMap(system[0])["text"] != prompt.CliPrefix || asMap(system[1])["text"] != prompt.Identity || !strings.Contains(asMap(system[2])["text"].(string), "agent rules") {
		t.Fatal("wrong system blocks")
	}
	messages := body["messages"].([]any)
	prefix := asMap(messages[0])
	reminders := prefix["content"].([]any)
	if prefix["role"] != "user" || len(reminders) != 3 || !strings.Contains(asMap(reminders[0])["text"].(string), "<system-reminder>") || !strings.Contains(asMap(reminders[1])["text"].(string), "account:bigmodel-start-plan/GLM-5.3-Flash") {
		t.Fatalf("wrong system reminders: %#v", reminders)
	}
	last := asMap(messages[1])["content"].([]any)
	if _, ok := asMap(last[0])["cache_control"]; ok {
		t.Fatal("earlier cache control retained")
	}
	if _, ok := asMap(last[1])["cache_control"]; !ok {
		t.Fatal("last content not cached")
	}
	if _, ok := asMap(body["tools"].([]any)[0])["cache_control"]; ok {
		t.Fatal("tool cache control retained")
	}
	var user map[string]string
	if json.Unmarshal([]byte(asMap(body["metadata"])["user_id"].(string)), &user) != nil || user["device_id"] != c.Device || user["session_id"] != plan.HTTP.Headers.Get("x-session-id") {
		t.Fatal("wrong user metadata")
	}
	c.Key = "paid.fake"
	req.StorageJSON = storage(c)
	paid, err := prepareRequest(req, sender)
	if err != nil {
		t.Fatal(err)
	}
	if paid.Gift || !strings.HasPrefix(paid.HTTP.URL, "https://open.bigmodel.cn/api/anthropic/v1/messages") || paid.HTTP.Headers.Get("x-api-key") != c.Key || paid.HTTP.Headers.Get("Authorization") != "Bearer "+c.Key {
		t.Fatal("named paid model did not use plan")
	}
}
func TestErrorClassification(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		body        string
		want        string
		outStatus   int
		retry, risk bool
		wide        bool
	}{
		{"user cap", 429, `{"code":3008}`, "3008", 429, true, false, false},
		{"model cap", 429, `{"error":{"code":"3009"}}`, "3009", 429, true, false, false},
		{"balance", 200, `{"code":1113}`, "quota_exhausted", 429, false, false, true},
		{"quota", 200, `{"error":{"code":1005}}`, "quota_exhausted", 429, false, false, true},
		{"generic 429", 429, `{}`, "quota_exhausted", 429, false, false, true},
		{"risk", 405, `{"code":3012}`, "force_cooldown", 403, false, true, false},
		{"unsupported client", 405, `{"code":3012,"msg":"Unsupported client. Please use the official ZCode client."}`, pluginabi.ErrorCodeRequestScoped, 400, false, false, false},
		{"client is not supported", 405, `{"code":3012,"msg":"This client is not supported. Please upgrade."}`, pluginabi.ErrorCodeRequestScoped, 400, false, false, false},
		{"client not supported", 405, `{"code":3012,"msg":"Client not supported"}`, pluginabi.ErrorCodeRequestScoped, 400, false, false, false},
		{"empty envelope", 200, `{"code":0,"msg":"","logid":"20261206094640"}`, "empty_response", 502, false, false, false},
		{"empty envelope null fields", 200, `{"code":0,"type":null,"content":null}`, "empty_response", 502, false, false, false},
		{"empty envelope empty type string", 200, `{"code":0,"type":"","content":null}`, "empty_response", 502, false, false, false},
		{"empty envelope valid type null content", 200, `{"code":0,"type":"message","content":null}`, "empty_response", 502, false, false, false},
		{"empty envelope valid type non-array content", 200, `{"code":0,"type":"message","content":123}`, "empty_response", 502, false, false, false},
		{"empty envelope non-message type array content", 200, `{"code":0,"type":"other","content":[]}`, "empty_response", 502, false, false, false},
		{"empty envelope non-array content", 200, `{"code":0,"content":123}`, "empty_response", 502, false, false, false},
		{"blank 200 body", 200, "   \n\t ", "empty_response", 502, false, false, false},
		{"valid message with code 0", 200, `{"code":0,"type":"message","content":[]}`, "", 0, false, false, false},
		{"valid anthropic message", 200, `{"type":"message","content":[{"type":"text","text":"ok"}]}`, "", 0, false, false, false},
		{"unusual", 403, `{"message":"unusual activity"}`, "force_cooldown", 403, false, true, false},
		{"WAF", 403, `<html>errors.aliyun.com</html>`, "request_scoped", 400, false, false, false},
		{"5xx", 503, `{}`, "upstream_error", 503, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := classify(tc.status, nil, []byte(tc.body))
			if d.Code != tc.want || d.Status != tc.outStatus || d.Retry != tc.retry || d.Risk != tc.risk {
				t.Fatalf("decision=%+v", d)
			}
			var perr *pluginabi.Error
			if err := decisionError(d); !errors.As(err, &perr) || perr.CredentialScoped != tc.wide {
				t.Fatalf("decisionError=%#v", err)
			}
			if tc.want == pluginabi.ErrorCodeRequestScoped && !perr.IsRequestScoped() {
				t.Fatalf("expected request_scoped error, got %#v", perr)
			}
		})
	}
}

// TestQuotaRefusalCarriesTheRetryWindow pins what a quota or concurrency refusal
// hands CPA: a Retry-After is the only deadline it states, and without it the
// credential is retried while the window is still open.
func TestQuotaRefusalCarriesTheRetryWindow(t *testing.T) {
	at := time.Now().Add(90 * time.Second).UTC().Format(http.TimeFormat)
	for _, tc := range []struct {
		name    string
		status  int
		headers http.Header
		body    string
		want    int
	}{
		{"quota seconds", 429, http.Header{"Retry-After": {"120"}}, `{"code":1113}`, 120},
		{"quota http date", 200, http.Header{"Retry-After": {at}}, `{"code":1005}`, 90},
		{"concurrency seconds", 429, http.Header{"Retry-After": {"15"}}, `{"code":3008}`, 15},
		{"no statement", 429, nil, `{}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := classify(tc.status, tc.headers, []byte(tc.body))
			if tc.want == 0 {
				if d.RetryAfter != 0 {
					t.Fatalf("RetryAfter = %d, want none", d.RetryAfter)
				}
				return
			}
			if d.RetryAfter < tc.want-2 || d.RetryAfter > tc.want {
				t.Fatalf("RetryAfter = %d, want about %d", d.RetryAfter, tc.want)
			}
			var perr *pluginabi.Error
			if err := decisionError(d); !errors.As(err, &perr) || perr.RetryAfterSeconds != d.RetryAfter {
				t.Fatalf("decisionError did not carry the window: %#v", err)
			}
		})
	}
}

func TestBusyRetriesReuseBytes(t *testing.T) {
	setAuthDir(t.TempDir())
	old := waitFunc
	defer func() { waitFunc = old }()
	var actual []time.Duration
	waitFunc = func(d time.Duration) { actual = append(actual, d) }
	var bodies [][]byte
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		bodies = append(bodies, append([]byte(nil), r.Body...))
		if len(bodies) <= 6 {
			return pluginapi.HTTPResponse{StatusCode: 429, Body: []byte(`{"code":3008}`)}, nil
		}
		return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"type":"message","content":[]}`)}, nil
	}}
	c := credential{Site: "zai", Key: "testkey", Device: "00000000-0000-4000-8000-000000000001", UID: "retry"}
	_, err := execute(pluginapi.ExecutorRequest{AuthID: "retry", Model: "GLM-5.3", StorageJSON: storage(c), Payload: []byte(`{"model":"GLM-5.3","messages":[]}`)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if len(actual) != len(waits) || len(bodies) != 7 {
		t.Fatalf("waits=%d asks=%d", len(actual), len(bodies))
	}
	for i := range waits {
		if actual[i] != waits[i] || !bytes.Equal(bodies[0], bodies[i+1]) {
			t.Fatal("retry changed request bytes or delays")
		}
	}
}
func TestRiskMarkerBlocksOtherModelsAndRestarts(t *testing.T) {
	dir := t.TempDir()
	setAuthDir(dir)
	c := credential{Site: "zai", Key: "testkey", Device: "00000000-0000-4000-8000-000000000001", UID: "risk-test"}
	if err := blockAccount(c, "one"); err != nil {
		t.Fatal(err)
	}
	riskState.Lock()
	riskState.blocked = map[string]bool{}
	riskState.Unlock()
	if blocked, err := blockedAccount(c, "two"); err != nil || !blocked {
		t.Fatal("persisted account marker missing")
	}
	sender := &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatal("blocked account reached upstream")
		return pluginapi.HTTPResponse{}, nil
	}}
	if _, err := prepareRequest(pluginapi.ExecutorRequest{AuthID: "two", Model: "other-model", StorageJSON: storage(c)}, sender); err == nil {
		t.Fatal("blocked account was accepted")
	}
}

func TestRiskMarkerFailureDoesNotRetry(t *testing.T) {
	dir := t.TempDir()
	setAuthDir(dir)
	c := credential{Site: "zai", Key: "testkey", Device: "device", UID: "unwritable-risk"}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	d := classify(405, nil, []byte(`{"code":3012}`))
	recordRisk(requestPlan{Credential: c, AuthID: "risk-failure"}, &d)
	if d.Retry || !d.Risk || !strings.Contains(d.Message, "could not persist") {
		t.Fatalf("risk decision did not report persistence failure: %+v", d)
	}
	if blocked, _ := blockedAccount(c, "risk-failure"); !blocked {
		t.Fatal("account must remain blocked in the current process")
	}
	riskState.Lock()
	riskState.blocked = map[string]bool{}
	riskState.Unlock()
	if _, err := blockedAccount(c, "risk-failure"); err == nil {
		t.Fatal("unavailable marker directory must fail closed")
	}
}

func TestRiskResponseNeverRetriedAndBlocksOtherModels(t *testing.T) {
	setAuthDir(t.TempDir())
	var calls int
	sender := &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls++
		return pluginapi.HTTPResponse{StatusCode: 405, Body: []byte(`{"code":3012}`)}, nil
	}}
	c := credential{Site: "zai", Key: "fixture-key", Device: "fixture-device", UID: "blocked-once"}
	req := pluginapi.ExecutorRequest{AuthID: "risk-execution", Model: "model-a", StorageJSON: storage(c), Payload: []byte(`{"model":"model-a","messages":[]}`)}
	if _, err := execute(req, sender); err == nil || !strings.Contains(err.Error(), "3012") {
		t.Fatal("risk response did not return the expected error")
	}
	req.Model = "model-b"
	if _, err := execute(req, sender); err == nil || calls != 1 {
		t.Fatalf("risk response reached the upstream again: calls=%d", calls)
	}
}

func TestUnsupportedClientAndEmptyEnvelopeDoNotBlockAccount(t *testing.T) {
	dir := t.TempDir()
	setAuthDir(dir)
	var step int
	sender := &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		step++
		switch step {
		case 1:
			return pluginapi.HTTPResponse{StatusCode: 405, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"code":3012,"msg":"Unsupported client. Please use the official ZCode client."}`)}, nil
		case 2:
			return pluginapi.HTTPResponse{StatusCode: 405, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"code":3012,"msg":"This client is not supported. Please update."}`)}, nil
		case 3:
			return pluginapi.HTTPResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"code":0,"msg":"","logid":"short-circuit"}`)}, nil
		case 4:
			return pluginapi.HTTPResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"code":0,"type":null,"content":null}`)}, nil
		case 5:
			return pluginapi.HTTPResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte("  \n ")}, nil
		default:
			return pluginapi.HTTPResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{"type":"message","content":[{"type":"text","text":"ok"}]}`)}, nil
		}
	}}
	c := credential{Site: "bigmodel", Key: "fixture-key", Device: "fixture-device", UID: "not-blocked"}
	req := pluginapi.ExecutorRequest{AuthID: "client-check", Model: "glm-5.4", StorageJSON: storage(c), Payload: []byte(`{"model":"glm-5.4","messages":[{"role":"user","content":"ping"}]}`)}
	for _, label := range []string{"Unsupported client", "This client is not supported"} {
		_, err := execute(req, sender)
		var perr *pluginabi.Error
		if !errors.As(err, &perr) || perr.Code != pluginabi.ErrorCodeRequestScoped || !perr.IsRequestScoped() || perr.HTTPStatus != 400 || !strings.Contains(perr.Message, "check app_version") {
			t.Fatalf("%s did not return request_scoped 400 with version guidance: %#v", label, err)
		}
	}
	for _, label := range []string{"empty envelope", "null-field envelope", "blank 200 body"} {
		_, err := execute(req, sender)
		var perr *pluginabi.Error
		if !errors.As(err, &perr) || perr.Code != "empty_response" || perr.HTTPStatus != 502 {
			t.Fatalf("%s was not rejected as 502 empty_response: %#v", label, err)
		}
	}
	if blocked, err := blockedAccount(c, "client-check"); err != nil || blocked {
		t.Fatalf("protocol/envelope errors must not block the account: blocked=%v err=%v", blocked, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".blocked") {
			t.Fatalf("unexpected risk marker written: %s", e.Name())
		}
	}
	resp, err := execute(req, sender)
	if err != nil || !bytes.Contains(resp.Payload, []byte(`"ok"`)) || resp.Metadata["upstream_model"] != "glm-5.4" {
		t.Fatalf("account could not execute after protocol/envelope errors: resp=%+v err=%v", resp, err)
	}
}

func TestExecuteStreamRejectsEmptyGatewayEnvelope(t *testing.T) {
	cases := []struct {
		name        string
		contentType string
		chunks      []hostReadResponse
	}{
		{
			name:        "200 application/json empty envelope",
			contentType: "application/json",
			chunks: []hostReadResponse{
				{Payload: []byte(`{"code":0,"msg":"","logid":"json-short-circuit"}`), Done: true},
			},
		},
		{
			name:        "200 text/event-stream mislabeled empty envelope",
			contentType: "text/event-stream",
			chunks: []hostReadResponse{
				{Payload: []byte(`{"code":0,`)},
				{Payload: []byte(`"msg":"","logid":"sse-short-circuit"}`), Done: true},
			},
		},
		{
			name:        "200 missing content-type null-field envelope",
			contentType: "",
			chunks: []hostReadResponse{
				{Payload: []byte(`{"code":0,"type":null,"content":null}`), Done: true},
			},
		},
		{
			name:        "200 text/plain empty envelope",
			contentType: "text/plain",
			chunks: []hostReadResponse{
				{Payload: []byte(`{"code":0,"msg":"","logid":"plain-short-circuit"}`), Done: true},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			setAuthDir(dir)
			oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt := doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream
			defer func() {
				doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream = oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt
			}()

			queue := append([]hostReadResponse(nil), tc.chunks...)
			var closedSourceCount int
			var emittedCount int
			doHostStream = func(plan requestPlan, callbackID string) (hostStreamResponse, error) {
				headers := http.Header{}
				if tc.contentType != "" {
					headers.Set("Content-Type", tc.contentType)
				}
				return hostStreamResponse{StatusCode: 200, Headers: headers, StreamID: "up-1"}, nil
			}
			readStreamChunk = func(id string) (hostReadResponse, error) {
				if id != "up-1" || len(queue) == 0 {
					t.Fatalf("unexpected read on stream %q", id)
				}
				next := queue[0]
				queue = queue[1:]
				return next, nil
			}
			closeSourceStream = func(id string) {
				if id == "up-1" {
					closedSourceCount++
				}
			}
			emitStreamChunk = func(_ string, payload []byte) error {
				emittedCount++
				t.Errorf("unexpected stream emit: %q", payload)
				return nil
			}
			closeTargetStream = func(_ string, err error) {
				t.Errorf("unexpected async target close: %v", err)
			}

			c := credential{Site: "bigmodel", Key: "fixture-key", Device: "fixture-device", UID: "stream-empty-" + tc.name}
			req := pluginapi.ExecutorRequest{
				AuthID:      "stream-check-" + tc.name,
				Model:       "glm-5.4",
				StorageJSON: storage(c),
				Payload:     []byte(`{"model":"glm-5.4","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
			}
			res, err := executeStream(req, "cb-1", "target-1", &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
				t.Fatal("paid stream should not call balance sender")
				return pluginapi.HTTPResponse{}, nil
			}})
			if res != nil {
				t.Fatalf("expected nil result, got %#v", res)
			}
			var perr *pluginabi.Error
			if !errors.As(err, &perr) || perr.Code != "empty_response" || perr.HTTPStatus != 502 {
				t.Fatalf("executeStream error = %#v, want 502 empty_response", err)
			}
			if emittedCount != 0 {
				t.Fatalf("emitted %d chunks for empty gateway envelope", emittedCount)
			}
			if closedSourceCount != 1 {
				t.Fatalf("closeSourceStream count = %d, want 1", closedSourceCount)
			}
			gateMu.Lock()
			active := 0
			if g := gates[req.AuthID]; g != nil {
				active = g.active
			}
			gateMu.Unlock()
			if active != 0 {
				t.Fatalf("credential concurrency slot leaked: active=%d", active)
			}
			if blocked, berr := blockedAccount(c, req.AuthID); berr != nil || blocked {
				t.Fatalf("empty gateway envelope must not block account: blocked=%v err=%v", blocked, berr)
			}
			entries, rerr := os.ReadDir(dir)
			if rerr != nil {
				t.Fatal(rerr)
			}
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".blocked") {
					t.Fatalf("unexpected risk marker written: %s", e.Name())
				}
			}
		})
	}
}

func TestExecuteStreamForwardsNormalSSE(t *testing.T) {
	setAuthDir(t.TempDir())
	oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt := doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream
	defer func() {
		doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream = oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt
	}()

	queue := []hostReadResponse{
		{Payload: []byte("event: message_start\ndata: {\"type\":\"message_start\"}\n\n")},
		{Payload: []byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\"}\n\n"), Done: true},
	}
	var mu sync.Mutex
	var emitted [][]byte
	doneCh := make(chan error, 1)
	doHostStream = func(plan requestPlan, callbackID string) (hostStreamResponse, error) {
		return hostStreamResponse{
			StatusCode: 200,
			Headers:    http.Header{"Content-Type": {"text/event-stream"}},
			StreamID:   "sse-1",
		}, nil
	}
	readStreamChunk = func(id string) (hostReadResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		next := queue[0]
		queue = queue[1:]
		return next, nil
	}
	closeSourceStream = func(string) {}
	emitStreamChunk = func(_ string, payload []byte) error {
		mu.Lock()
		emitted = append(emitted, append([]byte(nil), payload...))
		mu.Unlock()
		return nil
	}
	closeTargetStream = func(_ string, err error) {
		doneCh <- err
	}

	c := credential{Site: "bigmodel", Key: "fixture-key", Device: "fixture-device", UID: "stream-ok"}
	req := pluginapi.ExecutorRequest{
		AuthID:      "stream-ok-auth",
		Model:       "glm-5.4",
		StorageJSON: storage(c),
		Payload:     []byte(`{"model":"glm-5.4","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
	}
	res, err := executeStream(req, "cb-ok", "target-ok", &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatal("paid stream should not call balance sender")
		return pluginapi.HTTPResponse{}, nil
	}})
	if err != nil || res == nil {
		t.Fatalf("executeStream failed on valid SSE: res=%#v err=%v", res, err)
	}
	select {
	case closeErr := <-doneCh:
		if closeErr != nil {
			t.Fatalf("stream closed with error: %v", closeErr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SSE stream completion")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(emitted) != 2 || !bytes.Contains(emitted[0], []byte("message_start")) || !bytes.Contains(emitted[1], []byte("content_block_delta")) {
		t.Fatalf("emitted = %q", emitted)
	}
}

func TestStreamReplayPreservesClassifiedErrors(t *testing.T) {
	cases := []struct {
		name        string
		replayCT    string
		replayCode  int
		replayBody  string
		wantCode    string
		wantStatus  int
		wantBlocked bool
	}{
		{
			name:        "replay 405+3012 risk control blocks account and surfaces 403",
			replayCT:    "application/json",
			replayCode:  405,
			replayBody:  `{"code":3012}`,
			wantCode:    "force_cooldown",
			wantStatus:  403,
			wantBlocked: true,
		},
		{
			name:        "replay 405+3012 unsupported client surfaces request_scoped 400 without blocking",
			replayCT:    "application/json",
			replayCode:  405,
			replayBody:  `{"code":3012,"msg":"This client is not supported."}`,
			wantCode:    pluginabi.ErrorCodeRequestScoped,
			wantStatus:  400,
			wantBlocked: false,
		},
		{
			name:        "replay 200 application/json empty envelope surfaces 502 empty_response",
			replayCT:    "application/json",
			replayCode:  200,
			replayBody:  `{"code":0,"msg":"","logid":"replay-json"}`,
			wantCode:    "empty_response",
			wantStatus:  502,
			wantBlocked: false,
		},
		{
			name:        "replay 200 text/event-stream empty envelope stops replay and surfaces 502 empty_response",
			replayCT:    "text/event-stream",
			replayCode:  200,
			replayBody:  `{"code":0,"msg":"","logid":"replay-sse"}`,
			wantCode:    "empty_response",
			wantStatus:  502,
			wantBlocked: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			setAuthDir(dir)
			oldWait := waitFunc
			oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
			defer func() {
				waitFunc = oldWait
				doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
			}()
			waitFunc = func(time.Duration) {}
			openSourceStream = openUpstreamStream

			reads := map[string][]hostReadResponse{
				"first":  {{Done: true}},
				"replay": {{Payload: []byte(tc.replayBody), Done: true}},
			}
			var replays int
			var closeErr error
			doHostStream = func(plan requestPlan, callbackID string) (hostStreamResponse, error) {
				replays++
				return hostStreamResponse{
					StatusCode: tc.replayCode,
					Headers:    http.Header{"Content-Type": {tc.replayCT}},
					StreamID:   "replay",
				}, nil
			}
			readStreamChunk = func(id string) (hostReadResponse, error) {
				q := reads[id]
				if len(q) == 0 {
					t.Fatalf("unexpected read on %q", id)
				}
				reads[id] = q[1:]
				return q[0], nil
			}
			closeSourceStream = func(string) {}
			emitStreamChunk = func(_ string, payload []byte) error {
				t.Fatalf("unexpected emit during classified replay error: %q", payload)
				return nil
			}
			closeTargetStream = func(_ string, err error) {
				closeErr = err
			}

			c := credential{Site: "bigmodel", Key: "fixture-key", Device: "fixture-device", UID: "replay-" + tc.name}
			plan := requestPlan{
				HTTP:       pluginapi.HTTPRequest{URL: "https://example.test/v1/messages"},
				Credential: c,
				AuthID:     "replay-auth-" + tc.name,
			}
			released := false
			forwardStream("first", "target", plan, "cb", false, func() { released = true })
			if !released {
				t.Fatal("credential slot was not released")
			}
			if replays != 1 {
				t.Fatalf("replays = %d, want 1", replays)
			}
			var perr *pluginabi.Error
			if !errors.As(closeErr, &perr) || perr.Code != tc.wantCode || perr.HTTPStatus != tc.wantStatus {
				t.Fatalf("closeErr = %#v, want code=%q status=%d", closeErr, tc.wantCode, tc.wantStatus)
			}
			blocked, err := blockedAccount(c, plan.AuthID)
			if err != nil || blocked != tc.wantBlocked {
				t.Fatalf("blocked = %v err = %v, want %v", blocked, err, tc.wantBlocked)
			}
		})
	}
}

func TestExecuteStreamReplaysInitialReadTransportError(t *testing.T) {
	setAuthDir(t.TempDir())
	oldWait := waitFunc
	oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
	defer func() {
		waitFunc = oldWait
		doHostStream, readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldDo, oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
	}()
	waitFunc = func(time.Duration) {}
	openSourceStream = openUpstreamStream

	var mu sync.Mutex
	var openCalls int
	closedSources := map[string]int{}
	var emitted [][]byte
	doneCh := make(chan error, 1)

	doHostStream = func(plan requestPlan, callbackID string) (hostStreamResponse, error) {
		mu.Lock()
		openCalls++
		id := fmt.Sprintf("sse-%d", openCalls)
		mu.Unlock()
		return hostStreamResponse{
			StatusCode: 200,
			Headers:    http.Header{"Content-Type": {"text/event-stream"}},
			StreamID:   id,
		}, nil
	}
	replayChunks := []hostReadResponse{
		{Payload: []byte("event: message_start\ndata: {\"type\":\"message_start\"}\n\n")},
		{Payload: []byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"), Done: true},
	}
	readStreamChunk = func(id string) (hostReadResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		if id == "sse-1" {
			return hostReadResponse{}, errors.New("upstream stream reset before first chunk")
		}
		if id != "sse-2" || len(replayChunks) == 0 {
			t.Fatalf("unexpected read on stream %q", id)
		}
		next := replayChunks[0]
		replayChunks = replayChunks[1:]
		return next, nil
	}
	closeSourceStream = func(id string) {
		mu.Lock()
		closedSources[id]++
		mu.Unlock()
	}
	emitStreamChunk = func(_ string, payload []byte) error {
		mu.Lock()
		emitted = append(emitted, append([]byte(nil), payload...))
		mu.Unlock()
		return nil
	}
	closeTargetStream = func(_ string, err error) {
		doneCh <- err
	}

	authID := "stream-first-read-replay-auth"
	c := credential{Site: "bigmodel", Key: "fixture-key", Device: "fixture-device", UID: "stream-replay-uid"}
	req := pluginapi.ExecutorRequest{
		AuthID:      authID,
		Model:       "glm-5.4",
		StorageJSON: storage(c),
		Payload:     []byte(`{"model":"glm-5.4","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
	}
	res, err := executeStream(req, "cb-replay", "target-replay", &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatal("paid stream should not call balance sender")
		return pluginapi.HTTPResponse{}, nil
	}})
	if err != nil || res == nil {
		t.Fatalf("executeStream should hand off first-read error for bounded replay, got res=%#v err=%v", res, err)
	}
	select {
	case closeErr := <-doneCh:
		if closeErr != nil {
			t.Fatalf("replayed stream closed with error: %v", closeErr)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for replayed SSE stream")
	}
	// Wait briefly for defer release() to run after closeTargetStream returns.
	deadline := time.Now().Add(time.Second)
	for {
		gateMu.Lock()
		active := 0
		if g := gates[authID]; g != nil {
			active = g.active
		}
		gateMu.Unlock()
		if active == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("credential concurrency slot leaked: active=%d", active)
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if openCalls != 2 {
		t.Fatalf("openCalls = %d, want 2", openCalls)
	}
	if closedSources["sse-1"] != 1 || closedSources["sse-2"] != 1 || len(closedSources) != 2 {
		t.Fatalf("closedSources = %v, want sse-1:1 and sse-2:1", closedSources)
	}
	if len(emitted) != 2 || !bytes.Contains(emitted[0], []byte("message_start")) || !bytes.Contains(emitted[1], []byte("message_stop")) {
		t.Fatalf("emitted = %q", emitted)
	}
}

func TestStreamDistinguishesMidStreamSourceInterruptAndEmitFailure(t *testing.T) {
	t.Run("mid-stream upstream interruption reports interrupted without replaying", func(t *testing.T) {
		oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
		defer func() {
			readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
		}()
		reads := 0
		closedCount := 0
		releaseCount := 0
		var closeErr error
		readStreamChunk = func(id string) (hostReadResponse, error) {
			reads++
			if reads == 1 {
				return hostReadResponse{Payload: []byte("data: partial\n\n")}, nil
			}
			return hostReadResponse{}, errors.New("upstream EOF")
		}
		closeSourceStream = func(id string) {
			if id == "src-1" {
				closedCount++
			}
		}
		emitStreamChunk = func(string, []byte) error { return nil }
		closeTargetStream = func(_ string, err error) { closeErr = err }
		openSourceStream = func(requestPlan, string) (string, error) {
			t.Fatal("must not replay after partial payload was emitted")
			return "", nil
		}
		forwardStream("src-1", "target", requestPlan{}, "cb", false, func() { releaseCount++ })
		if closeErr == nil || closeErr.Error() != "upstream stream interrupted" {
			t.Fatalf("closeErr = %v, want 'upstream stream interrupted'", closeErr)
		}
		if closedCount != 1 {
			t.Fatalf("closeSourceStream count = %d, want 1", closedCount)
		}
		if releaseCount != 1 {
			t.Fatalf("release count = %d, want 1", releaseCount)
		}
	})

	t.Run("target emit failure closes immediately without replaying or fake upstream error", func(t *testing.T) {
		oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen := readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream
		defer func() {
			readStreamChunk, closeSourceStream, emitStreamChunk, closeTargetStream, openSourceStream = oldRead, oldCloseSrc, oldEmit, oldCloseTgt, oldOpen
		}()
		closedCount := 0
		releaseCount := 0
		closeCalled := 0
		var closeErr error
		readStreamChunk = func(string) (hostReadResponse, error) {
			return hostReadResponse{Payload: []byte("data: hello\n\n")}, nil
		}
		closeSourceStream = func(id string) {
			if id == "src-emit" {
				closedCount++
			}
		}
		emitStreamChunk = func(string, []byte) error {
			return errors.New("client disconnected")
		}
		closeTargetStream = func(_ string, err error) {
			closeCalled++
			closeErr = err
		}
		openSourceStream = func(requestPlan, string) (string, error) {
			t.Fatal("must not replay when target emit fails")
			return "", nil
		}
		forwardStream("src-emit", "target", requestPlan{}, "cb", false, func() { releaseCount++ })
		if closeCalled != 1 || closeErr != nil {
			t.Fatalf("closeCalled=%d closeErr=%v, want 1 and nil", closeCalled, closeErr)
		}
		if closedCount != 1 {
			t.Fatalf("closeSourceStream count = %d, want 1", closedCount)
		}
		if releaseCount != 1 {
			t.Fatalf("release count = %d, want 1", releaseCount)
		}
	})
}

func TestPaidRouteModelNormalizationAndPassthrough(t *testing.T) {
	setAuthDir(t.TempDir())
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		t.Fatalf("paid Coding Plan route must not make side-channel requests: %s", r.URL)
		return pluginapi.HTTPResponse{}, nil
	}}
	for _, tc := range []struct {
		name      string
		site      string
		reqModel  string
		wantModel string
		wantURL   string
	}{
		{"bigmodel lowercase official model passed through verbatim", "bigmodel", "glm-5.3-flash", "glm-5.3-flash", "https://open.bigmodel.cn/api/anthropic/v1/messages?beta=true"},
		{"zai whitespace trimmed and case preserved", "zai", " glm-5.4 ", "glm-5.4", "https://api.z.ai/api/anthropic/v1/messages?beta=true"},
		{"zai mixed-case model preserved verbatim", "zai", "GLM-5-Turbo", "GLM-5-Turbo", "https://api.z.ai/api/anthropic/v1/messages?beta=true"},
		{"paid custom/future model passed through verbatim", "bigmodel", " glm-6-preview ", "glm-6-preview", "https://open.bigmodel.cn/api/anthropic/v1/messages?beta=true"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := credential{Site: tc.site, Key: "paid.key", Device: "00000000-0000-4000-8000-000000000001", UID: "paid-user"}
			payload := []byte(`{"model":"` + tc.reqModel + `","system":"keep my system prompt","messages":[{"role":"user","content":"hello"}],"max_tokens":64}`)
			req := pluginapi.ExecutorRequest{
				AuthID:      "paid-auth",
				Model:       tc.reqModel,
				Payload:     payload,
				StorageJSON: storage(c),
				Headers:     http.Header{"X-Session-Id": {"conv-1"}},
				Query:       url.Values{"beta": {"true"}},
			}
			plan, err := prepareRequest(req, sender)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Gift {
				t.Fatal("paid credential routed through gift path")
			}
			if plan.Model != tc.wantModel {
				t.Fatalf("plan.Model = %q, want %q", plan.Model, tc.wantModel)
			}
			if plan.HTTP.URL != tc.wantURL {
				t.Fatalf("URL = %q, want %q", plan.HTTP.URL, tc.wantURL)
			}
			if plan.HTTP.Headers.Get("x-api-key") != c.Key || plan.HTTP.Headers.Get("Authorization") != "Bearer "+c.Key {
				t.Fatal("paid auth headers missing")
			}
			var body map[string]any
			if err := json.Unmarshal(plan.HTTP.Body, &body); err != nil {
				t.Fatal(err)
			}
			if body["model"] != tc.wantModel {
				t.Fatalf("body.model = %v, want %q", body["model"], tc.wantModel)
			}
			if body["system"] != "keep my system prompt" {
				t.Fatalf("paid system prompt was modified: %#v", body["system"])
			}
			msgs, _ := body["messages"].([]any)
			if len(msgs) != 1 || asMap(msgs[0])["content"] != "hello" {
				t.Fatalf("paid messages were modified: %#v", msgs)
			}
		})
	}
}

func TestLoginReportsLookupFailures(t *testing.T) {
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		if strings.Contains(r.URL, "getCustomerInfo") {
			return pluginapi.HTTPResponse{StatusCode: 502, Body: []byte(`{"code":502}`)}, nil
		}
		if strings.Contains(r.URL, "billing/balance") {
			return pluginapi.HTTPResponse{StatusCode: 503, Body: []byte(`{"code":503}`)}, nil
		}
		t.Fatal("unexpected lookup")
		return pluginapi.HTTPResponse{}, nil
	}}
	_, err := chooseCredential(sender, "bigmodel", "own", "fixture-token", "fixture-jwt", "fixture-device", "fixture-uid")
	if err == nil || !strings.Contains(err.Error(), "customer lookup failed") || !strings.Contains(err.Error(), "gift balance lookup failed") {
		t.Fatalf("lookup failures were misreported: %v", err)
	}
}

func TestRecordedBalanceQuota(t *testing.T) {
	raw, err := os.ReadFile("testdata/balance-recorded.json")
	if err != nil {
		t.Fatal(err)
	}
	var balance balanceData
	if err := json.Unmarshal(raw, &balance); err != nil {
		t.Fatal(err)
	}
	if !giftHasModel(balance, "GLM-5.3-Flash") {
		t.Fatal("recorded active gift bucket was not discovered")
	}
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/billing/balance"):
			return jsonReply(string(raw)), nil
		case strings.Contains(r.URL, "/billing/preview"):
			return jsonReply(`{"plans":[]}`), nil
		default:
			t.Fatalf("unexpected recorded quota request")
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(credential{Site: "zai", JWT: "fixture-jwt", Device: "fixture-device", Plan: "ZCODE GLOBAL BUILD"})}, sender)
	if err != nil || q.Subscription == nil || q.Subscription.Plan != "ZCODE GLOBAL BUILD" || q.Subscription.TierName != "Gift" {
		t.Fatal("recorded balance subscription not normalized")
	}
	if len(q.Groups) != 1 || len(q.Groups[0].Buckets) != 1 || q.Groups[0].Buckets[0].Window != "ZCODE GLOBAL BUILD · glm-5.3-flash" || q.Groups[0].Buckets[0].RemainingFraction != 299998296.0/300000000 {
		t.Fatal("recorded balance bucket not normalized")
	}
}

func TestPersonalLoginMintsPlanKeyAndPreservesLabel(t *testing.T) {
	dir := t.TempDir()
	key, _ := loadStateKey(dir)
	nonce, _ := newNonce()
	state, _ := sealState(key, loginState{FlowID: "0123456789abcdef0123456789abcdef", Site: "bigmodel", Mode: "own", Expires: time.Now().Add(time.Minute).Unix(), Nonce: nonce, Bearer: bytes.Repeat([]byte{3}, 32)})
	var endpoints []string
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		u, _ := url.Parse(r.URL)
		endpoints = append(endpoints, u.Path)
		switch {
		case strings.Contains(u.Path, "/oauth/cli/poll/"):
			return jsonReply(`{"status":"ready","token":"fake.jwt.token","bigmodel":{"accessToken":"fake-site-token"},"user":{"email":"123@phone.local","user_id":"123"}}`), nil
		case u.Path == "/api/biz/customer/getCustomerInfo":
			if r.Headers.Get("Authorization") != "fake-site-token" {
				t.Fatal("BigModel site token not sent bare")
			}
			return jsonReply(`{"organizations":[{"organizationId":"org1","organizationName":"默认机构","projects":[{"projectId":"project1","projectName":"默认项目","projectType":"1"}]}]}`), nil
		case strings.HasSuffix(u.Path, "/api_keys"):
			return jsonReply(`[{"name":"zcode-api-key","apiKey":"key-id"}]`), nil
		case strings.HasSuffix(u.Path, "/copy/key-id"):
			return jsonReply(`{"secretKey":"test-secret"}`), nil
		case u.Path == "/api/biz/subscription/list":
			if r.Headers.Get("Authorization") != "key-id.test-secret" {
				t.Fatal("plan key not sent bare")
			}
			return jsonReply(`[{"status":"VALID","productName":"Coding Pro"}]`), nil
		default:
			t.Errorf("unexpected endpoint %s", u.Path)
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	got, err := pollLogin(pluginapi.AuthLoginPollRequest{Host: pluginapi.HostConfigSummary{AuthDir: dir}, State: state}, sender)
	if err != nil || got.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("login status %s err %v", got.Status, err)
	}
	c, err := readCredential(got.Auth.StorageJSON)
	if err != nil {
		t.Fatal(err)
	}
	if c.Site != "bigmodel" || c.Key != "key-id.test-secret" || c.Plan != "Coding Pro" || c.UID != "123" || got.Auth.Label != "123" || !got.Auth.NextRefreshAfter.IsZero() {
		t.Fatal("wrong personal credential fields")
	}
	if len(endpoints) != 5 {
		t.Fatalf("endpoint count %d", len(endpoints))
	}
}
func TestQuotaNormalizedFixture(t *testing.T) {
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/usage/quota/limit"):
			return jsonReply(fmt.Sprintf(`{"limits":[{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":20,"nextResetTime":%d},{"type":"TOKENS_LIMIT","unit":6,"number":1,"percentage":60},{"type":"TIME_LIMIT","unit":5,"number":1,"percentage":25}]}`, (now+3600)*1000)), nil
		case strings.Contains(r.URL, "customer-package-reset/list"):
			return jsonReply(`{"fiveHourResets":[{"recordId":1,"available":true,"expireTime":"2099-01-01 00:00:00"},{"available":false}],"weekResets":[{"recordId":1,"available":true,"expireTime":"2099-01-01 00:00:00"}]}`), nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(fixtureBalance(now)), nil
		case strings.Contains(r.URL, "billing/preview"):
			return jsonReply(`{"plans":[{"plan_id":"a"},{"plan_id":"b"}]}`), nil
		default:
			t.Fatalf("unexpected quota endpoint")
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	c := credential{Site: "zai", Key: "fixture-key", JWT: "fixture-jwt", Device: "device", Plan: "Coding Pro", UID: "id"}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if q.Subscription == nil || q.Subscription.Plan != "Coding Pro" || q.Subscription.TierName != "Coding Plan" || len(q.Groups) != 1 || q.Groups[0].DisplayName != "ZCode" {
		t.Fatalf("unexpected quota shape")
	}
	buckets := q.Groups[0].Buckets
	if len(buckets) != 5 {
		t.Fatalf("bucket count %d", len(buckets))
	}
	paid := buckets[:3]
	if paid[0].Window != "5h" || paid[0].RemainingFraction != 0.8 || paid[0].Description != "Coding Plan 5-hour window" || paid[1].Window != "Weekly" || paid[1].RemainingFraction != 0.4 || paid[1].Description != "Coding Plan weekly window" || !strings.Contains(paid[2].Description, "not a model limit") {
		t.Fatal("wrong paid quota")
	}
	gift := buckets[3:]
	if len(gift) != 2 || gift[0].RemainingFraction != 0.75 || !strings.HasPrefix(gift[0].Description, "75 / 100 tokens left") || gift[1].RemainingFraction != 0 || !strings.Contains(gift[1].Description, "未开始") {
		t.Fatal("wrong gift quota")
	}
	metrics := map[string]float64{}
	for _, m := range q.Summary {
		metrics[m.Key] = m.Value
	}
	for k, v := range map[string]float64{"five_hour_resets": 1, "weekly_resets": 1, "gift_tokens_remaining": 75, "pending_claims": 2} {
		if metrics[k] != v {
			t.Errorf("metric %s=%v expected %v", k, metrics[k], v)
		}
	}
}
func TestModelsFromVendorCatalogAndGiftBalance(t *testing.T) {
	catalogCache.Lock()
	catalogCache.value = nil
	catalogCache.at = time.Time{}
	catalogCache.Unlock()
	now := time.Now().Unix()
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		switch {
		case strings.Contains(r.URL, "/client/configs"):
			return jsonReply(`{"configs":{"builtin_provider_config_json":"https://config.example.test/builtin.json"}}`), nil
		case strings.Contains(r.URL, "config.example.test"):
			return pluginapi.HTTPResponse{StatusCode: 200, Body: []byte(`{"config":{"providerConfigRules":{"providerRules":[{"providerId":"account:zai-individual-coding-plan","builtinModelIds":["GLM-5.3-Flash"]}]},"modelConfigRules":{"modelRules":[{"modelMatch":"GLM-5.3-Flash","config":{"properties":{"contextWindow":900000},"optionSpecs":{"maxOutputTokens":{"max":120000},"reasoningLevel":{"values":["disabled","high"]}}}}]}}}`)}, nil
		case strings.Contains(r.URL, "billing/balance"):
			return jsonReply(fixtureBalance(now)), nil
		default:
			t.Fatalf("unexpected model endpoint")
			return pluginapi.HTTPResponse{}, nil
		}
	}}
	c := credential{Site: "zai", Key: "key", JWT: "jwt", Device: "device"}
	response, err := modelsForAuth(pluginapi.AuthModelRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Models) != 1 || response.Models[0].ID != "glm-5.3-flash" || response.Models[0].DisplayName != "GLM-5.3-Flash" || response.Models[0].ContextLength != 900000 || response.Models[0].MaxCompletionTokens != 120000 || response.Models[0].Thinking.Levels[0] != "none" {
		t.Fatalf("wrong catalog models: %v", len(response.Models))
	}
}

func TestQuotaFailureKeepsKnownPlan(t *testing.T) {
	sender := &fakeSender{reply: func(pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		return pluginapi.HTTPResponse{}, fmt.Errorf("transport unavailable")
	}}
	c := credential{Site: "zai", Key: "key", JWT: "jwt", Device: "device", Plan: "Known plan"}
	q, err := quotaFetch(pluginapi.QuotaFetchRequest{StorageJSON: storage(c)}, sender)
	if err != nil {
		t.Fatal(err)
	}
	if q.Subscription == nil || q.Subscription.Plan != "Known plan" || q.Subscription.TierName != "Coding Plan" {
		t.Fatal("failed reads hid known subscription")
	}
}
func TestGiftModelCheckHasNoUpstreamFallback(t *testing.T) {
	setAuthDir(t.TempDir())
	now := time.Now().Unix()
	var calls []string
	sender := &fakeSender{reply: func(r pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
		calls = append(calls, r.URL)
		if strings.Contains(r.URL, "billing/balance") {
			return jsonReply(fixtureBalance(now)), nil
		}
		return pluginapi.HTTPResponse{}, fmt.Errorf("unexpected request")
	}}
	c := credential{Site: "zai", JWT: "jwt", Device: "device", UID: "no-fallback"}
	_, err := execute(pluginapi.ExecutorRequest{AuthID: "no-fallback", Model: "GLM-5.2", StorageJSON: storage(c), Payload: []byte(`{"model":"GLM-5.2","messages":[]}`)}, sender)
	if err == nil {
		t.Fatal("unavailable gift model should fail")
	}
	if len(calls) != 1 || !strings.Contains(calls[0], "billing/balance") {
		t.Fatal("gift eligibility failure made an upstream request")
	}
}
func TestConcurrencyGatePerCredential(t *testing.T) {
	configMu.Lock()
	old := currentConfig
	currentConfig.MaxConcurrency = 1
	configMu.Unlock()
	defer func() { configMu.Lock(); currentConfig = old; configMu.Unlock() }()
	release := acquire("concurrency-fixture")
	arrived := make(chan struct{})
	go func() { unlock := acquire("concurrency-fixture"); close(arrived); unlock() }()
	select {
	case <-arrived:
		t.Fatal("second request entered before release")
	case <-time.After(20 * time.Millisecond):
	}
	other := acquire("other-fixture")
	other()
	release()
	select {
	case <-arrived:
	case <-time.After(time.Second):
		t.Fatal("waiting request not released")
	}
}
func TestAuthParseAndRefreshBehavior(t *testing.T) {
	raw := []byte(`{"type":"zcode","site":"zai","key":"fixture-key","jwt":"fixture-jwt","device":"fixture-device","plan":"plan","uid":"id","email":"alice"}`)
	p := parseAuth(pluginapi.AuthParseRequest{Provider: "zcode", FileName: "fixture.json", RawJSON: raw})
	if !p.Handled || p.Auth.Provider != "zcode" || p.Auth.ID != "fixture.json" {
		t.Fatal("credential not recognized")
	}
	if parseAuth(pluginapi.AuthParseRequest{Provider: "other", RawJSON: raw}).Handled {
		t.Fatal("other provider claimed")
	}
	_, err := handleMethod("auth.refresh", []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "sign in again") {
		t.Fatal("refresh did not request relogin")
	}
}

// The management API writes fields such as note next to the credential, and CPA
// rebuilds the runtime auth from parseAuth's metadata on every reload. A parser
// that republishes identity keys alone makes those writes read back as
// unpersisted (the console reports "CPA did not persist note").
func TestParseAuthPreservesManagementFields(t *testing.T) {
	persisted := map[string]any{
		"type":            "zcode",
		"site":            "zai",
		"key":             "fixture-key",
		"jwt":             "fixture-jwt",
		"device":          "fixture-device",
		"uid":             "id",
		"email":           "alice@example.test",
		"oauth_provider":  "stale-entry",
		"note":            "work account",
		"prefix":          "z",
		"priority":        7,
		"weight":          3,
		"proxy_url":       "http://proxy.test:8080",
		"disable_cooling": true,
		"websockets":      false,
		"using_api":       true,
		"expired":         "2030-01-01T00:00:00Z",
		"request_retry":   2,
		"headers":         map[string]any{"X-Test": "1"},
		"excluded_models": []any{"m1"},
		"model_aliases":   []any{map[string]any{"name": "m", "alias": "a"}},
	}
	body, err := json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(body, &want); err != nil {
		t.Fatal(err)
	}
	credentialKeys := map[string]bool{"site": true, "key": true, "jwt": true, "device": true, "uid": true}
	resp := parseAuth(pluginapi.AuthParseRequest{Provider: "zcode", FileName: "zcode-x.json", RawJSON: body})
	if !resp.Handled {
		t.Fatal("credential not recognized")
	}
	for key, expected := range want {
		switch key {
		case "type", "email", "oauth_provider":
			continue
		}
		if credentialKeys[key] {
			continue
		}
		if got := resp.Auth.Metadata[key]; !reflect.DeepEqual(got, expected) {
			t.Fatalf("metadata[%q] = %#v, want %#v", key, got, expected)
		}
	}
	if got := resp.Auth.Metadata["type"]; got != credentialProvider {
		t.Fatalf("type = %#v", got)
	}
	if got := resp.Auth.Metadata["email"]; got != want["email"] {
		t.Fatalf("email = %#v", got)
	}
	if got := resp.Auth.Metadata["oauth_provider"]; got != entryForSite("zai") {
		t.Fatalf("oauth_provider = %#v", got)
	}
	for key := range credentialKeys {
		if _, ok := resp.Auth.Metadata[key]; ok {
			t.Fatalf("metadata[%q] echoed the credential; a stale copy would overwrite refreshed storage", key)
		}
	}
	if string(resp.Auth.StorageJSON) != string(body) {
		t.Fatal("storage did not round-trip the auth file")
	}
}
