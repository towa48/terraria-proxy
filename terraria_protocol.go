/*
Copyright (C) 2026 terraria-proxy contributors

This file is part of terraria-proxy.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.
*/

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	terrariaTCPHeaderSize = 2
	terrariaTCPPacketSize = terrariaTCPHeaderSize + 1
	terrariaTCPMaxFrame   = 1<<16 - 1
)

var (
	errTerrariaTCPFrameTooSmall = errors.New("terraria TCP frame length is smaller than the packet header")
	errTerrariaTCPFrameTooLarge = errors.New("terraria TCP frame length exceeds the protocol limit")
	errTerrariaEmptyDatagram    = errors.New("terraria datagram is empty")
)

// PacketWriter is the Go equivalent of OTAPI.PacketWriter's packet payload
// buffer. Terraria's two-byte TCP length prefix is added only when Packet is
// called, after the message body has been written.
type PacketWriter struct {
	payload bytes.Buffer
}

// NewPacketWriter creates an empty packet payload writer.
func NewPacketWriter() *PacketWriter {
	return &PacketWriter{}
}

// Write appends bytes to the packet payload.
func (w *PacketWriter) Write(data []byte) (int, error) {
	return w.payload.Write(data)
}

// WriteByte appends one byte to the packet payload.
func (w *PacketWriter) WriteByte(value byte) error {
	return w.payload.WriteByte(value)
}

// WriteUint16 appends a little-endian uint16 to the packet payload.
func (w *PacketWriter) WriteUint16(value uint16) error {
	var encoded [2]byte
	binary.LittleEndian.PutUint16(encoded[:], value)
	_, err := w.payload.Write(encoded[:])
	return err
}

// WriteUint32 appends a little-endian uint32 to the packet payload.
func (w *PacketWriter) WriteUint32(value uint32) error {
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], value)
	_, err := w.payload.Write(encoded[:])
	return err
}

// Reset discards the current packet payload.
func (w *PacketWriter) Reset() {
	w.payload.Reset()
}

// Packet creates one Terraria TCP frame. The message ID is the first byte
// after the two-byte little-endian frame length.
func (w *PacketWriter) Packet(messageID byte) ([]byte, error) {
	return EncodeTCPPacket(messageID, w.payload.Bytes())
}

// UDPDatagram preserves one crossplay UDP datagram without assigning meaning
// to its transport header. The UDP transport is stateful and is not the TCP
// packet format, so decoding its fields belongs in a later adapter layer.
type UDPDatagram struct {
	Data []byte
}

// DecodeUDPDatagram copies a non-empty datagram for safe use after the receive
// buffer is reused by net.PacketConn.
func DecodeUDPDatagram(data []byte) (UDPDatagram, error) {
	if len(data) == 0 {
		return UDPDatagram{}, errTerrariaEmptyDatagram
	}
	return UDPDatagram{Data: bytes.Clone(data)}, nil
}

// EncodeTCPPacket creates a Terraria TCP frame with a two-byte little-endian
// length prefix. The length includes the prefix itself and the message ID.
func EncodeTCPPacket(messageID byte, payload []byte) ([]byte, error) {
	frameLength := terrariaTCPPacketSize + len(payload)
	if frameLength > terrariaTCPMaxFrame {
		return nil, fmt.Errorf("%w: %d", errTerrariaTCPFrameTooLarge, frameLength)
	}

	frame := make([]byte, frameLength)
	binary.LittleEndian.PutUint16(frame[:terrariaTCPHeaderSize], uint16(frameLength))
	frame[terrariaTCPHeaderSize] = messageID
	copy(frame[terrariaTCPPacketSize:], payload)
	return frame, nil
}

// TCPPacket is one complete Terraria TCP application packet.
type TCPPacket struct {
	MessageID byte
	Payload   []byte
}

// TCPFramer incrementally extracts Terraria TCP packets from arbitrary stream
// chunks. A TCP read may contain a partial packet or multiple packets.
type TCPFramer struct {
	buffer []byte
}

// Feed appends a stream chunk and returns every complete packet available.
func (f *TCPFramer) Feed(chunk []byte) ([]TCPPacket, error) {
	f.buffer = append(f.buffer, chunk...)
	var packets []TCPPacket

	for len(f.buffer) >= terrariaTCPHeaderSize {
		frameLength := int(binary.LittleEndian.Uint16(f.buffer[:terrariaTCPHeaderSize]))
		if frameLength < terrariaTCPPacketSize {
			return nil, fmt.Errorf("%w: %d", errTerrariaTCPFrameTooSmall, frameLength)
		}
		if frameLength > terrariaTCPMaxFrame {
			return nil, fmt.Errorf("%w: %d", errTerrariaTCPFrameTooLarge, frameLength)
		}
		if len(f.buffer) < frameLength {
			break
		}

		frame := f.buffer[:frameLength]
		packets = append(packets, TCPPacket{
			MessageID: frame[terrariaTCPHeaderSize],
			Payload:   bytes.Clone(frame[terrariaTCPPacketSize:]),
		})
		f.buffer = f.buffer[frameLength:]
	}

	return packets, nil
}

// BufferedBytes reports the number of bytes retained for the next TCP frame.
func (f *TCPFramer) BufferedBytes() int {
	return len(f.buffer)
}

// Reset discards an incomplete TCP frame.
func (f *TCPFramer) Reset() {
	f.buffer = nil
}
