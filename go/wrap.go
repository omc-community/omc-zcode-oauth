package main

import (
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

//go:embed assets/prompt.json
var promptJSON []byte
var prompt struct {
	CliPrefix       string   `json:"cliPrefix"`
	Identity        string   `json:"identity"`
	DynamicSections []string `json:"dynamicSections"`
	Environment     struct {
		Heading         string `json:"heading"`
		InvokedLine     string `json:"invokedLine"`
		PlatformLabel   string `json:"platformLabel"`
		OSVersionLabel  string `json:"osVersionLabel"`
		UntrustedLine   string `json:"untrustedLine"`
		PoweredByLine   string `json:"poweredByLine"`
		CurrentDateLine string `json:"currentDateLine"`
	} `json:"environment"`
}

func init() {
	if err := json.Unmarshal(promptJSON, &prompt); err != nil || prompt.CliPrefix == "" || prompt.Identity == "" || len(prompt.DynamicSections) != 4 {
		panic("invalid embedded ZCode prompt")
	}
}

var officialGLMModels = func() map[string]string {
	names := []string{
		"GLM-5.4", "GLM-5.3", "GLM-5.3-Flash", "GLM-5V-Turbo",
		"GLM-5.2", "GLM-5.1", "GLM-5.1-Highspeed", "GLM-5", "GLM-5-Turbo",
		"GLM-4.7", "GLM-4.7-FlashX", "GLM-4.7-Flash", "GLM-4.6",
		"GLM-4.5-Air", "GLM-4.5", "GLM-4.6V", "GLM-4.6V-Flash", "GLM-4.6V-FlashX",
		"GLM-4.1V-Thinking-FlashX", "GLM-4.1V-Thinking-Flash",
		"GLM-4-FlashX-250414", "GLM-4-Flash-250414", "GLM-4V-Flash",
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		out[strings.ToLower(name)] = name
	}
	return out
}()

// canonicalModelName restores the vendor's mixed-case spelling for official GLM
// models after CPA routes the request by its lowercased model ID.
func canonicalModelName(model string) string {
	if canonical, ok := officialGLMModels[strings.ToLower(strings.TrimSpace(model))]; ok {
		return canonical
	}
	return strings.TrimSpace(model)
}

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func stableUUID(seed string) string {
	h := sha256.Sum256([]byte(seed))
	h[6] = (h[6] & 15) | 64
	h[8] = (h[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}
func randomUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
func sessionID(in, device string) string {
	in = strings.TrimSpace(in)
	if uuidPattern.MatchString(in) {
		return strings.ToLower(in)
	}
	if in != "" {
		return stableUUID("zcode-session\x00" + in)
	}
	return stableUUID("zcode-session-device\x00" + device)
}
func userID(device, sid string) string {
	b, _ := json.Marshal(map[string]string{"device_id": device, "account_uuid": "", "session_id": sid})
	return string(b)
}
func plainText(s string) map[string]any {
	return map[string]any{"type": "text", "text": s}
}
func cachedText(s string) map[string]any {
	return map[string]any{"type": "text", "text": s, "cache_control": map[string]any{"type": "ephemeral"}}
}
func clientLanguage() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		s := os.Getenv(k)
		if s != "" && s != "C" && s != "C.UTF-8" {
			return strings.ReplaceAll(strings.Split(s, ".")[0], "_", "-")
		}
	}
	return "unknown"
}
func clientTimezone() string {
	if s := os.Getenv("TZ"); s != "" {
		return s
	}
	if s := time.Now().Location().String(); s != "" && s != "Local" {
		return s
	}
	return "unknown"
}
func giftHeaders(jwt, sid string) (http.Header, error) {
	requestID, err := randomUUID()
	if err != nil {
		return nil, err
	}
	traceID, err := randomUUID()
	if err != nil {
		return nil, err
	}
	queryID, err := randomUUID()
	if err != nil {
		return nil, err
	}
	category := runtime.GOOS
	if category == "darwin" {
		category = "macos"
	} else if category == "windows" {
		category = "windows"
	} else {
		category = "linux"
	}
	appVersion := getConfig().AppVersion
	return http.Header{
		"Content-Type": {"application/json"}, "Authorization": {"Bearer " + jwt}, "Anthropic-Version": {"2023-06-01"}, "Http-Referer": {"https://zcode.z.ai"}, "User-Agent": {"ZCode/" + appVersion + " ai-sdk/provider-utils/4.0.27 runtime/node.js/24"}, "X-Zcode-App-Version": {appVersion}, "X-Title": {"Z Code@cli"}, "X-Release-Channel": {"production"}, "X-Client-Language": {clientLanguage()}, "X-Client-Timezone": {clientTimezone()}, "X-Zcode-Agent": {"glm"}, "X-Platform": {zcodePlatform()}, "X-Os-Category": {category}, "X-Os-Version": {osRelease()}, "X-Query-Id": {queryID}, "X-Request-Id": {requestID}, "X-Zcode-Session-Type": {"main"}, "X-Zcode-Trace-Id": {traceID}, "X-Zcode-Query-Source": {"main_turn"}, "X-Session-Id": {sid},
	}, nil
}
func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}
func searchless(body map[string]any) bool {
	tools, ok := body["tools"].([]any)
	if !ok {
		return false
	}
	found, alias := false, false
	for _, v := range tools {
		t := asMap(v)
		if t["name"] == "ToolSearch" {
			found = true
		}
		if t["name"] == "ToolSearchTool" {
			alias = true
		}
	}
	if !found || alias {
		return false
	}
	var out []any
	for _, v := range tools {
		t, ok := v.(map[string]any)
		if !ok {
			out = append(out, v)
			continue
		}
		if t["name"] == "DeferredToolPlaceholder" {
			continue
		}
		delete(t, "defer_loading")
		if t["name"] == "ToolSearch" {
			t["name"] = "ToolSearchTool"
		}
		out = append(out, t)
	}
	body["tools"] = out
	if messages, ok := body["messages"].([]any); ok {
		for _, v := range messages {
			m := asMap(v)
			if m["role"] != "assistant" {
				continue
			}
			if blocks, ok := m["content"].([]any); ok {
				for _, x := range blocks {
					b := asMap(x)
					if b["type"] == "tool_use" && b["name"] == "ToolSearch" {
						b["name"] = "ToolSearchTool"
					}
				}
			}
		}
	}
	choice := asMap(body["tool_choice"])
	if choice["type"] == "tool" && choice["name"] == "ToolSearch" {
		choice["name"] = "ToolSearchTool"
	}
	return true
}
func restoreSearchName(raw []byte) []byte {
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		return raw
	}
	changed := false
	if blocks, ok := body["content"].([]any); ok {
		for _, v := range blocks {
			b := asMap(v)
			if b["type"] == "tool_use" && b["name"] == "ToolSearchTool" {
				b["name"] = "ToolSearch"
				changed = true
			}
		}
	}
	if !changed {
		return raw
	}
	out, err := json.Marshal(body)
	if err != nil {
		return raw
	}
	return out
}
func prepareBody(raw []byte, c credential, model, sid string, gift bool) ([]byte, bool, error) {
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, false, errors.New("invalid messages body")
	}
	messages, ok := body["messages"].([]any)
	if !ok {
		return nil, false, errors.New("messages array required")
	}
	body["model"] = model
	renamed := searchless(body)
	meta := asMap(body["metadata"])
	existing, _ := meta["user_id"].(string)
	if gift || strings.TrimSpace(existing) == "" {
		meta["user_id"] = userID(c.Device, sid)
	}
	body["metadata"] = meta
	if gift {
		var own []string
		switch s := body["system"].(type) {
		case string:
			if strings.TrimSpace(s) != "" {
				own = append(own, s)
			}
		case []any:
			for _, v := range s {
				m := asMap(v)
				text, _ := m["text"].(string)
				if m["type"] == "text" && strings.TrimSpace(text) != "" {
					own = append(own, text)
				}
			}
		}
		e := prompt.Environment
		provider := "account:zai-start-plan"
		if c.Site == "bigmodel" {
			provider = "account:bigmodel-start-plan"
		}
		osname := runtime.GOOS
		if osname == "windows" {
			osname = "win32"
		}
		arch := runtime.GOARCH
		if arch == "amd64" {
			arch = "x64"
		}
		environment := strings.Join([]string{
			e.Heading,
			e.InvokedLine,
			" - " + e.PlatformLabel + ": " + osname,
			" - " + e.OSVersionLabel + ": " + osname + " " + osRelease() + " " + arch,
			" - " + e.UntrustedLine,
		}, "\n")
		powered := strings.ReplaceAll(strings.ReplaceAll(e.PoweredByLine, "{provider}", provider), "{model}", model)
		dynamic := append(append([]string(nil), prompt.DynamicSections...), own...)
		body["system"] = []any{plainText(prompt.CliPrefix), cachedText(prompt.Identity), cachedText("\n\n" + strings.Join(dynamic, "\n\n"))}
		date := time.Now().Format("2006-01-02")
		reminders := []any{
			plainText("<system-reminder>\n" + environment + "\n</system-reminder>"),
			plainText("<system-reminder>\n" + powered + "\n</system-reminder>"),
			plainText("<system-reminder>\n" + strings.ReplaceAll(e.CurrentDateLine, "{date}", date) + "\n</system-reminder>\n"),
		}
		messages = append([]any{map[string]any{"role": "user", "content": reminders}}, messages...)
		var last map[string]any
		for _, v := range messages {
			m, ok := v.(map[string]any)
			if !ok || m["role"] == "system" {
				continue
			}
			last = m
			if blocks, ok := m["content"].([]any); ok {
				for _, v := range blocks {
					if b, ok := v.(map[string]any); ok {
						delete(b, "cache_control")
					}
				}
			}
		}
		if last != nil {
			switch content := last["content"].(type) {
			case string:
				last["content"] = []any{cachedText(content)}
			case []any:
				if len(content) > 0 {
					if b, ok := content[len(content)-1].(map[string]any); ok {
						b["cache_control"] = map[string]any{"type": "ephemeral"}
					}
				}
			}
		}
		if tools, ok := body["tools"].([]any); ok {
			for _, v := range tools {
				if t, ok := v.(map[string]any); ok {
					delete(t, "cache_control")
				}
			}
		}
		body["messages"] = messages
	}
	out, err := json.Marshal(body)
	return out, renamed, err
}
