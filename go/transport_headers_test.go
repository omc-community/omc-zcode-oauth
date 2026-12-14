package main

import (
	"net/http"
	"testing"
)

func TestUpstreamMessageHeadersSeparatesWebsocketTransport(t *testing.T) {
	source := http.Header{
		"Connection": {"keep-alive, Upgrade, X-Connection-Only"},
		"Upgrade":    {"websocket"}, "Sec-Websocket-Key": {"fake"},
		"Sec-Websocket-Version": {"13"}, "Sec-Websocket-Protocol": {"responses"},
		"X-Connection-Only": {"private"}, "Proxy-Authorization": {"fake"},
		"Content-Length": {"0"}, "Transfer-Encoding": {"chunked"},
		"X-Session-Id": {"conversation"}, "Anthropic-Version": {"2023-06-01"},
	}
	got := upstreamMessageHeaders(source)
	if len(got) != 2 || got.Get("X-Session-Id") != "conversation" || got.Get("Anthropic-Version") != "2023-06-01" {
		t.Fatalf("unexpected upstream headers: %v", got)
	}
	if source.Get("Upgrade") != "websocket" {
		t.Fatal("mutated inbound handshake")
	}
	if upstreamMessageHeaders(nil) == nil {
		t.Fatal("nil headers cannot be populated")
	}
}

// Regression (P2-2): JSON-unmarshaled http.Header maps preserve non-canonical
// lowercase header keys. All hop-by-hop, Connection-nominated, and WebSocket
// headers must be stripped regardless of key casing.
func TestUpstreamMessageHeadersHandlesNonCanonicalLowercaseKeys(t *testing.T) {
	source := http.Header{
		"connection":             {"keep-alive, upgrade, x-custom-hop"},
		"upgrade":                {"websocket"},
		"sec-websocket-key":      {"fake-key"},
		"sec-websocket-version":  {"13"},
		"sec-websocket-protocol": {"responses"},
		"x-custom-hop":           {"drop-me"},
		"proxy-connection":       {"keep-alive"},
		"transfer-encoding":      {"chunked"},
		"content-length":         {"42"},
		"host":                   {"example.invalid"},
		"x-session-id":           {"keep-session"},
		"anthropic-version":      {"2023-06-01"},
	}
	got := upstreamMessageHeaders(source)
	if len(got) != 2 {
		t.Fatalf("expected 2 surviving headers, got %v", got)
	}
	if got["x-session-id"][0] != "keep-session" || got["anthropic-version"][0] != "2023-06-01" {
		t.Fatalf("surviving headers altered: %v", got)
	}
	if source["upgrade"][0] != "websocket" {
		t.Fatal("mutated inbound lowercase header map")
	}
}
