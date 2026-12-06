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
	reliableUDPMessageID  = 0x80
	reliableUDPStateID    = 0x81
	reliableUDPHeaderSize = 7
)

var (
	errTerrariaTCPFrameTooSmall  = errors.New("terraria TCP frame length is smaller than the packet header")
	errTerrariaTCPFrameTooLarge  = errors.New("terraria TCP frame length exceeds the protocol limit")
	errTerrariaEmptyDatagram     = errors.New("terraria datagram is empty")
	errReliableUDPHeaderTooSmall = errors.New("reliable UDP header is truncated")
	errReliableUDPMessageType    = errors.New("unsupported reliable UDP message type")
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

// TCPFrame converts the datagram's first byte to a Terraria TCP message ID.
// This is the provisional bridge mapping; the native crossplay UDP transport
// has additional session fields that are not decoded yet.
func (d UDPDatagram) TCPFrame() ([]byte, error) {
	if len(d.Data) == 0 {
		return nil, errTerrariaEmptyDatagram
	}
	return EncodeTCPPacket(d.Data[0], d.Data[1:])
}

// UDPFromTCPPacket converts a framed Terraria packet back to one UDP
// datagram using the provisional message-ID-plus-payload mapping.
func UDPFromTCPPacket(packet TCPPacket) UDPDatagram {
	data := make([]byte, 1+len(packet.Payload))
	data[0] = packet.MessageID
	copy(data[1:], packet.Payload)
	return UDPDatagram{Data: data}
}

// ReliableUDPHeader is the sequence-bearing header observed in 0x80 UDP
// datagrams. The meaning of the remaining control message types is not
// assumed here because a single capture cannot establish their wire format.
type ReliableUDPHeader struct {
	MessageID    byte
	ConnectionID [4]byte
	Sequence     uint16
	Payload      []byte
	Raw          []byte
}

// ParseReliableUDP extracts the fields common to the observed 0x80 datagrams.
func ParseReliableUDP(data []byte) (ReliableUDPHeader, error) {
	if len(data) < reliableUDPHeaderSize {
		return ReliableUDPHeader{}, errReliableUDPHeaderTooSmall
	}
	if data[0] != reliableUDPMessageID && data[0] != reliableUDPStateID {
		return ReliableUDPHeader{}, fmt.Errorf("%w: 0x%02x", errReliableUDPMessageType, data[0])
	}
	var connectionID [4]byte
	copy(connectionID[:], data[1:5])
	return ReliableUDPHeader{
		MessageID:    data[0],
		ConnectionID: connectionID,
		Sequence:     binary.LittleEndian.Uint16(data[5:7]),
		Payload:      bytes.Clone(data[7:]),
		Raw:          bytes.Clone(data),
	}, nil
}

// SequenceStatus describes how a sequence-bearing UDP datagram was received.
type SequenceStatus uint8

const (
	SequenceInOrder SequenceStatus = iota
	SequenceOutOfOrder
	SequenceDuplicate
)

// ReliableUDPReceiver reorders 0x80 datagrams and removes duplicates. It uses
// uint16 serial-number arithmetic so sequence wraparound is handled.
type ReliableUDPReceiver struct {
	next    uint16
	started bool
	pending map[uint16]ReliableUDPHeader
}

// Push adds one datagram and returns newly contiguous packets in sequence
// order. Duplicate packets return no packets and do not replace buffered data.
func (r *ReliableUDPReceiver) Push(data []byte) ([]ReliableUDPHeader, SequenceStatus, error) {
	packet, err := ParseReliableUDP(data)
	if err != nil {
		return nil, SequenceDuplicate, err
	}
	if r.pending == nil {
		r.pending = make(map[uint16]ReliableUDPHeader)
	}
	if !r.started {
		r.started = true
		r.next = packet.Sequence
	}
	if packet.Sequence != r.next && !sequenceAhead(packet.Sequence, r.next) {
		return nil, SequenceDuplicate, nil
	}
	if _, exists := r.pending[packet.Sequence]; exists {
		return nil, SequenceDuplicate, nil
	}

	status := SequenceOutOfOrder
	if packet.Sequence == r.next {
		status = SequenceInOrder
	}
	r.pending[packet.Sequence] = packet

	var ready []ReliableUDPHeader
	for {
		packet, exists := r.pending[r.next]
		if !exists {
			break
		}
		ready = append(ready, packet)
		delete(r.pending, r.next)
		r.next++
	}
	return ready, status, nil
}

// NextSequence returns the next sequence number not delivered to the caller.
func (r *ReliableUDPReceiver) NextSequence() (uint16, bool) {
	return r.next, r.started
}

func sequenceAhead(sequence, reference uint16) bool {
	return sequence != reference && int16(sequence-reference) > 0
}

func isReliableUDPMessage(messageID byte) bool {
	return messageID == reliableUDPMessageID || messageID == reliableUDPStateID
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
