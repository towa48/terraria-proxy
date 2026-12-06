package main

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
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
		0x00,
		'h', 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x01,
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

func TestTerrariaTCPFramerHandlesPartialAndMultiplePackets(t *testing.T) {
	first, err := EncodeTCPPacket(3, []byte{0x10, 0x20})
	if err != nil {
		t.Fatal(err)
	}
	second, err := EncodeTCPPacket(4, []byte{0x30})
	if err != nil {
		t.Fatal(err)
	}

	var framer TCPFramer
	packets, err := framer.Feed(append(first[:2], first[2:4]...))
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 0 || framer.BufferedBytes() != 4 {
		t.Fatalf("partial feed returned %d packets with %d buffered bytes", len(packets), framer.BufferedBytes())
	}

	chunk := append(append([]byte{}, first[4:]...), second...)
	packets, err = framer.Feed(chunk)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 2 {
		t.Fatalf("framer returned %d packets; want 2", len(packets))
	}
	if packets[0].MessageID != 3 || !bytes.Equal(packets[0].Payload, []byte{0x10, 0x20}) {
		t.Fatalf("first packet = %#v", packets[0])
	}
	if packets[1].MessageID != 4 || !bytes.Equal(packets[1].Payload, []byte{0x30}) {
		t.Fatalf("second packet = %#v", packets[1])
	}
}

func TestDecodeUDPDatagramCopiesPayload(t *testing.T) {
	input := []byte{0x20, 0x10, 0x00}
	datagram, err := DecodeUDPDatagram(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0] = 0xff
	if !bytes.Equal(datagram.Data, []byte{0x20, 0x10, 0x00}) {
		t.Fatalf("datagram payload changed after input reuse: %x", datagram.Data)
	}
}

func TestUDPProxyForwardsDatagrams(t *testing.T) {
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	proxyProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyProbe.LocalAddr().(*net.UDPAddr)
	_ = proxyProbe.Close()

	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		buffer := make([]byte, 64)
		read, client, readErr := upstream.ReadFromUDP(buffer)
		if readErr == nil {
			_, _ = upstream.WriteToUDP(buffer[:read], client)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	proxyDone := make(chan error, 1)
	go func() {
		proxyDone <- udpProxy(ctx, proxyAddr, upstream.LocalAddr().String(), time.Second, nil)
	}()

	client, err := net.DialUDP("udp4", nil, proxyAddr)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer client.Close()

	deadline := time.Now().Add(2 * time.Second)
	response := make([]byte, 64)
	var read int
	for {
		if _, err := client.Write([]byte("ping")); err != nil {
			cancel()
			t.Fatal(err)
		}
		readDeadline := time.Now().Add(100 * time.Millisecond)
		if readDeadline.After(deadline) {
			readDeadline = deadline
		}
		_ = client.SetReadDeadline(readDeadline)
		read, err = client.Read(response)
		if err == nil {
			break
		}
		if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() || time.Now().After(deadline) {
			cancel()
			t.Fatal(err)
		}
	}
	if !bytes.Equal(response[:read], []byte("ping")) {
		cancel()
		t.Fatalf("UDP proxy response = %q; want %q", response[:read], "ping")
	}

	cancel()
	select {
	case err := <-proxyDone:
		if err != context.Canceled {
			t.Fatalf("udpProxy() = %v; want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("udpProxy did not stop after context cancellation")
	}
	<-echoDone
}
