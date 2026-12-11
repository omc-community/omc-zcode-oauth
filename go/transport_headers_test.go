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
