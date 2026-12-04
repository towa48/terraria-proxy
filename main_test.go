package main

import (
	"bytes"
	"testing"
)

func TestPortFromAddress(t *testing.T) {
	tests := []struct {
		address string
		port    int
		wantErr bool
	}{
		{":7777", 7777, false},
		{"127.0.0.1:1", 1, false},
		{":65535", 65535, false},
		{":0", 0, true},
		{":65536", 0, true},
		{"7777", 0, true},
	}
	for _, test := range tests {
		got, err := portFromAddress(test.address)
		if (err != nil) != test.wantErr || got != test.port {
			t.Errorf("portFromAddress(%q) = %d, %v; want %d, error=%v", test.address, got, err, test.port, test.wantErr)
		}
	}
}

func TestBuildPayload(t *testing.T) {
	got := buildPayload("A", 7777)
	want := []byte{
		0xF2, 0x03, 0x00, 0x00,
		0x61, 0x1E, 0x00, 0x00,
		0x01, 'A',
		0x0D, 'T', 'e', 'r', 'r', 'a', 'r', 'i', 'a', 'P', 'r', 'o', 'x', 'y',
		'h', 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("buildPayload() = % X; want % X", got, want)
	}
}

func TestWithDefaultPort(t *testing.T) {
	if got := withDefaultPort("terraria.example", "7777"); got != "terraria.example:7777" {
		t.Fatalf("withDefaultPort() = %q", got)
	}
	if got := withDefaultPort("terraria.example:7788", "7777"); got != "terraria.example:7788" {
		t.Fatalf("withDefaultPort() changed explicit port to %q", got)
	}
}
