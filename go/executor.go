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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

var waitFunc = time.Sleep

var waits = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, 900 * time.Millisecond, 1600 * time.Millisecond, 2800 * time.Millisecond, 4000 * time.Millisecond}

type credentialGate struct {
	cond   *sync.Cond
	active int
}

var gateMu sync.Mutex
var gates = map[string]*credentialGate{}

func acquire(id string) func() {
	gateMu.Lock()
	g := gates[id]
	if g == nil {
		g = &credentialGate{cond: sync.NewCond(&gateMu)}
		gates[id] = g
	}
	for g.active >= getConfig().MaxConcurrency {
		g.cond.Wait()
	}
	g.active++
	gateMu.Unlock()
	return func() { gateMu.Lock(); g.active--; g.cond.Broadcast(); gateMu.Unlock() }
}

var riskState struct {
	sync.RWMutex
	authDir string
	blocked map[string]bool
}

func setAuthDir(dir string) {
	if dir == "" {
		return
	}
	riskState.Lock()
	riskState.authDir = dir
	if riskState.blocked == nil {
		riskState.blocked = map[string]bool{}
	}
	riskState.Unlock()
}
func riskHash(c credential, id string) string {
	identity := c.Site + "\x00" + c.UID
	if c.UID == "" {
		identity = id
	}
	h := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(h[:16])
}
func blockedAccount(c credential, id string) (bool, error) {
	key := riskHash(c, id)
	riskState.RLock()
	dir, blocked := riskState.authDir, riskState.blocked[key]
	riskState.RUnlock()
	if blocked {
		return true, nil
	}
	if dir == "" {
		return false, errors.New("risk marker directory unavailable")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return false, errors.New("risk marker directory unavailable")
	}
	_, err := os.Stat(filepath.Join(dir, ".zcode-risk-"+key+".blocked"))
	if err == nil {
		return true, nil
	}
	if !os.IsNotExist(err) {
		return false, errors.New("cannot check risk marker")
	}
	return false, nil
}
func blockAccount(c credential, id string) error {
	key := riskHash(c, id)
	riskState.Lock()
	if riskState.blocked == nil {
		riskState.blocked = map[string]bool{}
	}
	riskState.blocked[key] = true
	dir := riskState.authDir
	riskState.Unlock()
	if dir == "" {
		return errors.New("risk marker directory unavailable")
	}
	f, err := os.OpenFile(filepath.Join(dir, ".zcode-risk-"+key+".blocked"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

type requestPlan struct {
	HTTP       pluginapi.HTTPRequest
	Gift       bool
	Model      string
	Renamed    bool
	Credential credential
	Token      string
	AuthID     string
}

func prepareRequest(req pluginapi.ExecutorRequest, sender httpSender) (requestPlan, error) {
	var plan requestPlan
	c, err := readCredential(req.StorageJSON)
	if err != nil {
		return plan, pluginabi.NewError("invalid_auth", "invalid ZCode credential", 401)
	}
	blocked, err := blockedAccount(c, req.AuthID)
	if err != nil {
		return plan, pluginabi.NewError("risk_store_unavailable", "cannot check ZCode account risk state", 503)
	}
	if blocked {
		return plan, pluginabi.NewError("force_cooldown", "ZCode account blocked by risk control (3012); contact ZCode support", 403)
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		return plan, pluginabi.NewError("invalid_request", "model is required", 400)
	}
	gift := c.Key == "" && c.KeyID == ""
	if gift {
		model = canonicalModelName(model)
		if c.JWT == "" {
			return plan, pluginabi.NewError("invalid_auth", "ZCode gift sign-in required", 401)
		}
		b, e := fetchBalance(sender, c)
		if e != nil {
			return plan, pluginabi.NewError("gift_unavailable", "could not verify ZCode gift balance", 503)
		}
		if !giftHasModel(b, model) {
			return plan, pluginabi.NewError("quota_exhausted", "no usable ZCode gift bucket for requested model", 429)
		}
	} else if c.KeyID != "" {
		if err := resolveProjectToken(sender, &c); err != nil {
			return plan, classifyProjectTokenError(err)
		}
	}
	sid := sessionID(req.Headers.Get("x-session-id"), c.Device)
	body, renamed, err := prepareBody(req.Payload, c, model, sid, gift)
	if err != nil {
		return plan, pluginabi.NewError("invalid_request", "invalid Anthropic Messages request", 400)
	}
	target := c.base() + "/v1/messages"
	headers := upstreamMessageHeaders(req.Headers)
	profile := (*pluginapi.HTTPWireProfile)(nil)
	token := ""
	if gift {
		target = zcodeRoot + "/api/v1/zcode-plan/anthropic/v1/messages"
		headers, err = giftHeaders(c.JWT, sid)
		if err != nil {
			return plan, pluginabi.NewError("random_error", "cannot create request ID", 500)
		}
		profile = &pluginapi.HTTPWireProfile{DisableAutoCompression: true}
	} else {
		if c.Key == "" {
			return plan, pluginabi.NewError("invalid_auth", "Coding Plan key unavailable", 401)
		}
		token = c.Key
		if len(req.Query) > 0 {
			target += "?" + req.Query.Encode()
		}
		headers.Del("Authorization")
		headers.Del("x-api-key")
		headers.Del("Content-Length")
		headers.Set("Authorization", "Bearer "+c.Key)
		headers.Set("x-api-key", c.Key)
		headers.Set("x-session-id", sid)
		headers.Set("Content-Type", "application/json")
	}
	return requestPlan{HTTP: pluginapi.HTTPRequest{Method: "POST", URL: target, Headers: headers, Body: body, WireProfile: profile}, Gift: gift, Model: model, Renamed: renamed, Credential: c, Token: token, AuthID: req.AuthID}, nil
}

// upstreamMessageHeaders separates the downstream transport from the upstream
// Messages request. In particular, a Responses WebSocket handshake must never
// turn an ordinary upstream HTTP POST into an upgrade request.
func upstreamMessageHeaders(source http.Header) http.Header {
	headers := source.Clone()
	if headers == nil {
		return http.Header{}
	}
	nominated := make(map[string]struct{})
	for k, vals := range source {
		if !strings.EqualFold(k, "connection") {
			continue
		}
		for _, value := range vals {
			for _, name := range strings.Split(value, ",") {
				if trimmed := strings.ToLower(strings.TrimSpace(name)); trimmed != "" {
					nominated[trimmed] = struct{}{}
				}
			}
		}
	}
	for name := range headers {
		lower := strings.ToLower(name)
		if _, ok := nominated[lower]; ok {
			delete(headers, name)
			continue
		}
		switch lower {
		case "connection", "upgrade", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "content-length", "host":
			delete(headers, name)
		default:
			if strings.HasPrefix(lower, "sec-websocket-") {
				delete(headers, name)
			}
		}
	}
	return headers
}

type disposition struct {
	Retry      bool
	Code       string
	Status     int
	Message    string
	Risk       bool
	RetryAfter int
	// CredentialWide marks a refusal that spends the account's Coding Plan quota,
	// which every model of the credential draws from.
	CredentialWide bool
}

func errorCode(raw []byte) string {
	var d map[string]json.RawMessage
	if json.Unmarshal(raw, &d) != nil {
		return ""
	}
	for _, key := range []string{"code", "error"} {
		v := d[key]
		if len(v) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(v, &s) == nil {
			if key == "code" {
				return s
			}
			continue
		}
		var n json.Number
		if key == "code" && json.Unmarshal(v, &n) == nil {
			return n.String()
		}
		if key == "error" {
			var inner map[string]json.RawMessage
			if json.Unmarshal(v, &inner) == nil {
				for _, k := range []string{"code", "type"} {
					if x := inner[k]; len(x) > 0 {
						if json.Unmarshal(x, &s) == nil {
							return s
						}
						if json.Unmarshal(x, &n) == nil {
							return n.String()
						}
					}
				}
			}
		}
	}
	return ""
}

func hasJSONStringEqual(d map[string]json.RawMessage, key, want string) bool {
	v, ok := d[key]
	if !ok {
		return false
	}
	var s string
	return json.Unmarshal(v, &s) == nil && s == want
}

func hasJSONArray(d map[string]json.RawMessage, key string) bool {
	v, ok := d[key]
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(v)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return false
	}
	var arr []json.RawMessage
	return json.Unmarshal(trimmed, &arr) == nil
}

func isUnsupportedClient(lower string) bool {
	return strings.Contains(lower, "unsupported client") ||
		strings.Contains(lower, "client is not supported") ||
		strings.Contains(lower, "client not supported")
}

// emptyGatewayEnvelope reports a 2xx vendor wrapper (such as {"code":0,"msg":""})
// that carries no Anthropic message payload. Legacy client versions hit this
// silent short-circuit on ZCode's edge gateway instead of an HTTP error.
// A valid Anthropic Messages object with code:0 must carry both type:"message"
// and an array "content" (allowing a valid empty array []).
func emptyGatewayEnvelope(raw []byte, code string) bool {
	if code != "0" {
		return false
	}
	var d map[string]json.RawMessage
	if json.Unmarshal(raw, &d) != nil || d == nil {
		return false
	}
	return !(hasJSONStringEqual(d, "type", "message") && hasJSONArray(d, "content"))
}

func classify(status int, headers http.Header, body []byte) disposition {
	lower := strings.ToLower(string(body))
	code := errorCode(body)
	if strings.Contains(lower, "errors.aliyun.com") {
		return disposition{Code: pluginabi.ErrorCodeRequestScoped, Status: 400, Message: fmt.Sprintf("Aliyun WAF blocked the network/IP (upstream HTTP %d)", status)}
	}
	if status == 405 && code == "3012" && isUnsupportedClient(lower) {
		// Pair ErrorCodeRequestScoped with HTTP 400 (matching the Aliyun WAF branch
		// above): CPA v8.0.62+ honors ErrorCodeRequestScoped directly, while older
		// CPA hosts (v8.0.49–v8.0.61) rely on HTTP 400 via clienterror.IsRequestFault
		// to skip credential cooldown and stop blind credential rotation across every
		// ZCode credential sharing the same app_version/prompt signature.
		return disposition{
			Code:    pluginabi.ErrorCodeRequestScoped,
			Status:  400,
			Message: "ZCode rejected the client version or prompt signature (3012); check app_version",
		}
	}
	if (status == 405 && code == "3012") || strings.Contains(lower, "unusual activity") {
		return disposition{Code: "force_cooldown", Status: 403, Message: "ZCode account blocked by risk control (3012); contact ZCode support", Risk: true}
	}
	hint := retryAfterHint(headers)
	if code == "3008" || code == "3009" {
		return disposition{Retry: true, Code: code, Status: 429, Message: "ZCode concurrency limit reached (code " + code + ")", RetryAfter: hint}
	}
	if code == "1113" || code == "1005" || status == 429 {
		// The Coding Plan's quota is account-level; the gift-bucket refusal in
		// prepareRequest is per model and deliberately stays model-scoped.
		return disposition{Code: "quota_exhausted", Status: 429, Message: "ZCode quota exhausted (code " + code + ")", RetryAfter: hint, CredentialWide: true}
	}
	if status >= 400 {
		return disposition{Code: "upstream_error", Status: status, Message: fmt.Sprintf("ZCode upstream failed (HTTP %d, code %s)", status, code)}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return disposition{Code: "empty_response", Status: 502, Message: "ZCode upstream returned an empty response body"}
	}
	if emptyGatewayEnvelope(body, code) {
		return disposition{Code: "empty_response", Status: 502, Message: "ZCode upstream returned an empty response envelope"}
	}
	return disposition{}
}
func decisionError(d disposition) error {
	err := pluginabi.NewError(d.Code, d.Message, d.Status)
	err.RetryAfterSeconds = d.RetryAfter
	err.CredentialScoped = d.CredentialWide
	return err
}

// retryAfterHint is how long ZCode says a limit still runs, in whole seconds, or 0
// when it says nothing. A refusal that carries Retry-After is the only deadline a
// quota or concurrency rejection states; CPA reads the number as the cooldown it
// applies, so without it the credential is retried while the window is still open.
func retryAfterHint(headers http.Header) int {
	value := ""
	if headers != nil {
		value = strings.TrimSpace(headers.Get("Retry-After"))
	}
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds > 0 {
			return seconds
		}
		return 0
	}
	at, err := http.ParseTime(value)
	if err != nil {
		return 0
	}
	wait := time.Until(at)
	if wait <= 0 {
		return 0
	}
	if seconds := int(wait / time.Second); seconds > 0 {
		return seconds
	}
	return 1
}
func recordRisk(plan requestPlan, d *disposition) {
	if d.Risk && blockAccount(plan.Credential, plan.AuthID) != nil {
		d.Message += "; could not persist the account risk marker, keep the plugin stopped until storage is fixed"
	}
}
func execute(req pluginapi.ExecutorRequest, sender httpSender) (pluginapi.ExecutorResponse, error) {
	release := acquire(req.AuthID)
	defer release()
	plan, err := prepareRequest(req, sender)
	if err != nil {
		return pluginapi.ExecutorResponse{}, err
	}
	for attempt := 0; ; attempt++ {
		resp, e := sender.Do(plan.HTTP)
		if e != nil {
			return pluginapi.ExecutorResponse{}, pluginabi.NewError("transport_error", "ZCode upstream transport failed", 503)
		}
		if resp.StatusCode == http.StatusUnauthorized && plan.Credential.KeyID != "" {
			invalidateProjectToken(plan.Credential, plan.Token)
		}
		d := classify(resp.StatusCode, resp.Headers, resp.Body)
		recordRisk(plan, &d)
		if d.Retry && attempt < len(waits) {
			waitFunc(waits[attempt])
			continue
		}
		if d.Retry {
			d.Code = "concurrency_exhausted"
			d.Status = 503
		}
		if d.Code != "" {
			return pluginapi.ExecutorResponse{}, decisionError(d)
		}
		body := resp.Body
		if plan.Renamed {
			body = restoreSearchName(body)
		}
		parsed, _ := url.Parse(plan.HTTP.URL)
		return pluginapi.ExecutorResponse{Payload: body, Headers: resp.Headers, Metadata: map[string]any{"upstream_host": parsed.Host, "upstream_model": plan.Model}}, nil
	}
}

type hostStreamResponse struct {
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers"`
	StreamID   string      `json:"stream_id"`
}
type hostReadResponse struct {
	Payload []byte `json:"payload"`
	Error   string `json:"error"`
	Done    bool   `json:"done"`
}

func startHostStream(plan requestPlan, callbackID string) (hostStreamResponse, error) {
	var response hostStreamResponse
	err := hostRPC("host.http.do_stream", map[string]any{"host_callback_id": callbackID, "request": plan.HTTP}, &response)
	return response, err
}
func readHostStream(id string) (hostReadResponse, error) {
	var r hostReadResponse
	err := hostRPC("host.http.stream_read", map[string]any{"stream_id": id}, &r)
	if err != nil {
		return r, errors.New("upstream stream read failed")
	}
	if r.Error != "" {
		return r, errors.New("upstream stream failed")
	}
	return r, nil
}
func closeHostStream(id string) {
	_ = hostRPC("host.http.stream_close", map[string]any{"stream_id": id}, nil)
}
func emitStream(id string, payload []byte) error {
	return hostRPC("host.stream.emit", map[string]any{"stream_id": id, "payload": payload}, nil)
}
func closeStream(id string, err error) {
	payload := map[string]any{"stream_id": id, "error": ""}
	if err != nil {
		payload["error"] = err.Error()
		var perr *pluginabi.Error
		if errors.As(err, &perr) && perr != nil {
			payload["error_detail"] = perr
		}
	}
	_ = hostRPC("host.stream.close", payload, nil)
}
func isJSONContentType(headers http.Header) bool {
	return headers != nil && strings.Contains(strings.ToLower(headers.Get("Content-Type")), "application/json")
}
func readStreamRemainder(id string, prefix []byte) ([]byte, error) {
	out := append([]byte(nil), prefix...)
	for {
		r, e := readStreamChunk(id)
		if e != nil {
			return nil, e
		}
		out = append(out, r.Payload...)
		if len(out) > 4<<20 {
			return nil, errors.New("upstream error body too large")
		}
		if r.Done {
			return out, nil
		}
	}
}
func readWholeStream(id string) ([]byte, error) {
	defer closeSourceStream(id)
	return readStreamRemainder(id, nil)
}

// peekStreamStart reads until the upstream yields non-whitespace bytes or ends,
// so executeStream can classify mislabeled JSON envelopes or errors before
// committing to SSE forwarding.
func peekStreamStart(id string) ([]byte, bool, error) {
	var buf []byte
	for {
		r, err := readStreamChunk(id)
		if err != nil {
			return buf, false, err
		}
		if len(r.Payload) > 0 {
			buf = append(buf, r.Payload...)
			if len(buf) > 4<<20 {
				return nil, false, errors.New("upstream stream chunk too large")
			}
		}
		if len(bytes.TrimSpace(buf)) > 0 || r.Done {
			return buf, r.Done, nil
		}
	}
}
func restoreStreamLine(line []byte) []byte {
	prefix := []byte("data:")
	if !bytes.HasPrefix(line, prefix) || !bytes.Contains(line, []byte("ToolSearchTool")) {
		return line
	}
	var event map[string]any
	if json.Unmarshal(bytes.TrimSpace(line[len(prefix):]), &event) != nil {
		return line
	}
	b := asMap(event["content_block"])
	if b["type"] != "tool_use" || b["name"] != "ToolSearchTool" {
		return line
	}
	b["name"] = "ToolSearch"
	raw, err := json.Marshal(event)
	if err != nil {
		return line
	}
	return append([]byte("data: "), raw...)
}

// emptyStreamWaits bounds the replay of a request whose upstream closed before
// the first payload. ZCode drops those quickly, so two short waits absorb a flap
// without hammering an account that is genuinely broken.
var emptyStreamWaits = []time.Duration{300 * time.Millisecond, 900 * time.Millisecond}

// Streaming host seams. Tests replace them to exercise retry behaviour without a
// plugin host; the defaults are the host RPCs used in production.
var (
	doHostStream      = startHostStream
	readStreamChunk   = readHostStream
	closeSourceStream = closeHostStream
	emitStreamChunk   = emitStream
	closeTargetStream = closeStream
	openSourceStream  = openUpstreamStream
)

// openUpstreamStream replays the prepared request and returns the upstream
// stream ID. Non-2xx or JSON responses are read and classified so real errors
// (such as 405+3012 or a 200 empty gateway envelope) are preserved instead of
// being swallowed as a generic empty-stream failure.
func openUpstreamStream(plan requestPlan, callbackID string) (string, error) {
	response, err := doHostStream(plan, callbackID)
	if err != nil {
		return "", pluginabi.NewError("transport_error", "ZCode upstream stream failed", 503)
	}
	if response.StatusCode == http.StatusUnauthorized && plan.Credential.KeyID != "" {
		invalidateProjectToken(plan.Credential, plan.Token)
	}
	if response.StreamID == "" {
		return "", pluginabi.NewError("transport_error", "ZCode upstream stream unavailable", 503)
	}
	if response.StatusCode >= 400 || isJSONContentType(response.Headers) {
		raw, readErr := readWholeStream(response.StreamID)
		if readErr != nil {
			return "", pluginabi.NewError("transport_error", "ZCode upstream stream failed", 503)
		}
		d := classify(response.StatusCode, response.Headers, raw)
		recordRisk(plan, &d)
		if d.Code != "" {
			return "", decisionError(d)
		}
		return "", pluginabi.NewError("upstream_error", "ZCode upstream rejected stream replay", 502)
	}
	return response.StreamID, nil
}

// streamFramer turns upstream SSE bytes into the chunk shape the host expects for
// the client protocol. An Anthropic client receives the upstream bytes untouched;
// every other protocol is converted host-side, and that converter only accepts
// one event per chunk, prefixed with "data:" and starting at byte zero.
type streamFramer struct {
	dataOnly bool
	pending  []byte
}

func (f *streamFramer) next(chunk []byte) [][]byte {
	if !f.dataOnly {
		if len(chunk) == 0 {
			return nil
		}
		return [][]byte{chunk}
	}
	f.pending = bytes.ReplaceAll(append(f.pending, chunk...), []byte("\r\n"), []byte("\n"))
	var frames [][]byte
	for {
		i := bytes.Index(f.pending, []byte("\n\n"))
		if i < 0 {
			return frames
		}
		if frame := streamDataFrame(f.pending[:i]); frame != nil {
			frames = append(frames, frame)
		}
		f.pending = f.pending[i+2:]
	}
}

// flush releases a trailing event that the upstream ended without a blank line.
func (f *streamFramer) flush() [][]byte {
	if !f.dataOnly || len(f.pending) == 0 {
		return nil
	}
	frame := streamDataFrame(f.pending)
	f.pending = nil
	if frame == nil {
		return nil
	}
	return [][]byte{frame}
}

// streamDataFrame rebuilds one SSE event as a single "data:" payload.
func streamDataFrame(event []byte) []byte {
	var data []byte
	for _, line := range bytes.Split(event, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\r"))
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		if len(data) > 0 {
			data = append(data, '\n')
		}
		data = append(data, bytes.TrimSpace(line[len("data:"):])...)
	}
	if len(data) == 0 {
		return nil
	}
	return append(append([]byte("data: "), data...), '\n', '\n')
}

// restoreDataFrame applies the search-tool rename to a single data frame and
// keeps its event separator intact.
func restoreDataFrame(frame []byte) []byte {
	restored := restoreStreamLine(bytes.TrimRight(frame, "\n"))
	return append(append(restored, '\n'), '\n')
}

type pumpOutcome int

const (
	pumpEOF pumpOutcome = iota
	pumpSourceError
	pumpEmitError
	pumpClassifiedError
)

// pumpStream copies one upstream stream into the target and reports why it
// stopped. emitted tracks payloads the client already received so a caller
// never replays a stream that produced output. Before the first SSE chunk is
// emitted, a leading JSON object (e.g. a mislabeled 200 empty gateway envelope)
// is classified and returned as pumpClassifiedError.
func pumpStream(source, target string, plan requestPlan, dataOnly bool, emitted *bool, initial []byte, initialDone bool) (pumpOutcome, error) {
	var held []byte
	var pending []byte
	checkedPrefix := *emitted
	framer := streamFramer{dataOnly: dataOnly}
	emit := func(frame []byte) bool {
		if len(frame) == 0 {
			return true
		}
		if emitStreamChunk(target, frame) != nil {
			return false
		}
		*emitted = true
		return true
	}
	processPayload := func(payload []byte) (pumpOutcome, bool) {
		if len(payload) == 0 {
			return pumpEOF, true
		}
		if dataOnly {
			for _, frame := range framer.next(payload) {
				if plan.Renamed {
					frame = restoreDataFrame(frame)
				}
				if !emit(frame) {
					return pumpEmitError, false
				}
			}
			return pumpEOF, true
		}
		if plan.Renamed {
			held = append(held, payload...)
			if len(held) > 4<<20 {
				return pumpSourceError, false
			}
			var ready []byte
			for {
				i := bytes.IndexByte(held, '\n')
				if i < 0 {
					break
				}
				ready = append(ready, restoreStreamLine(held[:i])...)
				ready = append(ready, '\n')
				held = held[i+1:]
			}
			payload = ready
		}
		if !emit(payload) {
			return pumpEmitError, false
		}
		return pumpEOF, true
	}
	flushRemaining := func() bool {
		if dataOnly {
			for _, frame := range framer.flush() {
				if plan.Renamed {
					frame = restoreDataFrame(frame)
				}
				if !emit(frame) {
					return false
				}
			}
			return true
		}
		if len(held) > 0 {
			return emit(restoreStreamLine(held))
		}
		return true
	}
	useInitial := len(initial) > 0 || initialDone
	for {
		var r hostReadResponse
		if useInitial {
			r = hostReadResponse{Payload: initial, Done: initialDone}
			useInitial = false
		} else {
			if source == "" {
				return pumpEOF, nil
			}
			var err error
			r, err = readStreamChunk(source)
			if err != nil {
				return pumpSourceError, err
			}
		}
		payload := r.Payload
		if !checkedPrefix {
			if len(payload) > 0 {
				pending = append(pending, payload...)
				if len(pending) > 4<<20 {
					return pumpSourceError, errors.New("upstream stream chunk too large")
				}
			}
			trimmed := bytes.TrimSpace(pending)
			if len(trimmed) == 0 {
				if r.Done {
					return pumpEOF, nil
				}
				continue
			}
			if trimmed[0] == '{' {
				raw := pending
				if !r.Done && source != "" {
					var err error
					raw, err = readStreamRemainder(source, raw)
					if err != nil {
						return pumpSourceError, err
					}
				}
				d := classify(http.StatusOK, nil, raw)
				recordRisk(plan, &d)
				if d.Code != "" {
					return pumpClassifiedError, decisionError(d)
				}
				if outcome, ok := processPayload(raw); !ok {
					return outcome, nil
				}
				if !flushRemaining() {
					return pumpEmitError, nil
				}
				return pumpEOF, nil
			}
			checkedPrefix = true
			payload = pending
			pending = nil
		}
		if outcome, ok := processPayload(payload); !ok {
			return outcome, nil
		}
		if r.Done {
			if !flushRemaining() {
				return pumpEmitError, nil
			}
			return pumpEOF, nil
		}
	}
}

// forwardStream streams one upstream response into the target stream. Nothing is
// emitted before the first upstream payload, so an upstream that closes empty or
// breaks before that point is replayed with the identical request bytes; once
// payload reached the client a failure is terminal.
func forwardStream(source, target string, plan requestPlan, callbackID string, dataOnly bool, release func()) {
	forwardStreamWithInitial(source, target, plan, callbackID, dataOnly, release, nil, false, false)
}

func forwardStreamWithInitial(source, target string, plan requestPlan, callbackID string, dataOnly bool, release func(), initial []byte, initialDone, initialFailed bool) {
	defer release()
	emitted := false
	for attempt := 0; ; attempt++ {
		var outcome pumpOutcome
		var streamErr error
		if initialFailed {
			outcome = pumpSourceError
			initialFailed = false
		} else {
			outcome, streamErr = pumpStream(source, target, plan, dataOnly, &emitted, initial, initialDone)
			initial, initialDone = nil, false
		}
		if source != "" {
			closeSourceStream(source)
			source = ""
		}
		switch outcome {
		case pumpClassifiedError:
			closeTargetStream(target, streamErr)
			return
		case pumpEmitError:
			closeTargetStream(target, nil)
			return
		case pumpEOF:
			if emitted {
				closeTargetStream(target, nil)
				return
			}
		case pumpSourceError:
			if emitted {
				closeTargetStream(target, errors.New("upstream stream interrupted"))
				return
			}
		}
		if emitted || attempt >= len(emptyStreamWaits) {
			closeTargetStream(target, errors.New("upstream stream closed before first payload"))
			return
		}
		waitFunc(emptyStreamWaits[attempt])
		next, err := openSourceStream(plan, callbackID)
		if err != nil {
			closeTargetStream(target, err)
			return
		}
		source = next
	}
}

// dataFramedChunks reports whether stream chunks must be re-framed as one
// `data:` payload per upstream event. CPA rewrites SourceFormat to this plugin's
// own input format, so the client protocol is read from the request path the
// host records: a Messages client consumes the upstream SSE untouched, while
// every other client is converted by a host converter that only parses a chunk
// beginning at byte zero with "data:" and holding exactly one event.
func dataFramedChunks(req pluginapi.ExecutorRequest) bool {
	path := strings.ToLower(strings.TrimSpace(requestPath(req)))
	if path != "" {
		return !strings.HasPrefix(path, "/v1/messages") && !strings.HasPrefix(path, "/v8/messages")
	}
	source := strings.ToLower(strings.TrimSpace(req.SourceFormat))
	return source != "" && source != "claude"
}

func requestPath(req pluginapi.ExecutorRequest) string {
	path, _ := req.Metadata["request_path"].(string)
	return path
}

func executeStream(req pluginapi.ExecutorRequest, callbackID, streamID string, sender httpSender) (map[string]any, error) {
	if streamID == "" {
		return nil, pluginabi.NewError("invalid_request", "stream ID required", 400)
	}
	release := acquire(req.AuthID)
	plan, err := prepareRequest(req, sender)
	if err != nil {
		release()
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		response, err := doHostStream(plan, callbackID)
		if err != nil {
			release()
			return nil, pluginabi.NewError("transport_error", "ZCode upstream stream failed", 503)
		}
		if response.StatusCode == http.StatusUnauthorized && plan.Credential.KeyID != "" {
			invalidateProjectToken(plan.Credential, plan.Token)
		}
		if response.StreamID == "" {
			release()
			return nil, pluginabi.NewError("transport_error", "ZCode upstream stream unavailable", 503)
		}
		var raw []byte
		var first []byte
		var done bool
		var initialFailed bool
		isNonStream := response.StatusCode >= 400 || isJSONContentType(response.Headers)
		if isNonStream {
			var e error
			raw, e = readWholeStream(response.StreamID)
			if e != nil {
				release()
				return nil, pluginabi.NewError("transport_error", "ZCode upstream stream failed", 503)
			}
		} else {
			var peekErr error
			first, done, peekErr = peekStreamStart(response.StreamID)
			if peekErr != nil {
				// First read failed before any payload reached the client: close
				// the broken upstream stream and let forwardStreamWithInitial run
				// the bounded same-credential replay (emptyStreamWaits).
				closeSourceStream(response.StreamID)
				response.StreamID = ""
				first = nil
				done = false
				initialFailed = true
			} else if trimmed := bytes.TrimSpace(first); len(trimmed) > 0 && trimmed[0] == '{' {
				isNonStream = true
				raw = first
				if !done {
					var e error
					raw, e = readStreamRemainder(response.StreamID, first)
					closeSourceStream(response.StreamID)
					if e != nil {
						release()
						return nil, pluginabi.NewError("transport_error", "ZCode upstream stream failed", 503)
					}
				} else {
					closeSourceStream(response.StreamID)
				}
			}
		}
		if isNonStream {
			d := classify(response.StatusCode, response.Headers, raw)
			recordRisk(plan, &d)
			if d.Retry && attempt < len(waits) {
				waitFunc(waits[attempt])
				continue
			}
			if d.Retry {
				d.Code = "concurrency_exhausted"
				d.Status = 503
			}
			if d.Code != "" {
				release()
				return nil, decisionError(d)
			}
			if plan.Renamed {
				raw = restoreSearchName(raw)
			}
			release()
			return map[string]any{"headers": response.Headers, "chunks": []pluginapi.ExecutorStreamChunk{{Payload: raw}}}, nil
		}
		if done && response.StreamID != "" {
			closeSourceStream(response.StreamID)
			response.StreamID = ""
		}
		go forwardStreamWithInitial(response.StreamID, streamID, plan, callbackID, dataFramedChunks(req), release, first, done, initialFailed)
		return map[string]any{"headers": response.Headers}, nil
	}
}
