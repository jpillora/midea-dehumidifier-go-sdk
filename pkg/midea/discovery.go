// Package midea discovers and controls Midea A1 dehumidifiers over the LAN.
package midea

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const DehumidifierType = 0xa1

// Device describes the fields reported by a Midea LAN discovery reply.
type Device struct {
	ID       uint64         `json:"id"`
	Endpoint netip.AddrPort `json:"endpoint"`
	Model    string         `json:"model"`
	Type     byte           `json:"type"`
	Protocol int            `json:"protocol"`
}

const discoveryProbe = "5a5a01114800920000000000000000000000000000000000000000000000000000000000000000007f75bd6b3e4f8b762e849c6e578d6590036e9d4342a50f1f569eb8ec918e92e5"

// Discover sends a read-only probe to one IPv4 address.
func Discover(ctx context.Context, address netip.Addr) (Device, error) {
	if !address.Is4() || !address.IsGlobalUnicast() {
		return Device{}, errors.New("discovery requires a unicast IPv4 address")
	}
	socket, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return Device{}, err
	}
	defer socket.Close()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := socket.SetDeadline(deadline); err != nil {
		return Device{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	probe, _ := hex.DecodeString(discoveryProbe)
	for _, port := range []uint16{6445, 20086} {
		if _, err := socket.WriteToUDPAddrPort(probe, netip.AddrPortFrom(address, port)); err != nil {
			return Device{}, err
		}
	}
	var buffer [2048]byte
	for {
		n, from, err := socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			if ctx.Err() != nil {
				return Device{}, ctx.Err()
			}
			return Device{}, fmt.Errorf("read Midea discovery reply: %w", err)
		}
		if from.Addr() == address {
			if device, err := parseDiscovery(address, buffer[:n]); err == nil {
				return device, nil
			}
		}
	}
}

func parseDiscovery(address netip.Addr, packet []byte) (Device, error) {
	if len(packet) < 56 {
		return Device{}, errors.New("truncated Midea discovery reply")
	}
	version := 2
	if packet[0] == 0x83 && packet[1] == 0x70 {
		version = 3
		packet = packet[8 : len(packet)-16]
	}
	if len(packet) < 72 || packet[0] != 0x5a || packet[1] != 0x5a {
		return Device{}, errors.New("invalid Midea discovery packet")
	}
	body, err := decryptInner(packet[40 : len(packet)-16])
	if err != nil {
		return Device{}, err
	}
	if len(body) < 41 || int(body[40]) > len(body)-41 {
		return Device{}, errors.New("malformed Midea discovery payload")
	}
	parts := strings.Split(string(body[41:41+int(body[40])]), "_")
	if len(parts) < 2 {
		return Device{}, errors.New("missing appliance type")
	}
	kind, err := strconv.ParseUint(parts[1], 16, 8)
	if err != nil {
		return Device{}, errors.New("invalid appliance type")
	}
	id := binary.LittleEndian.Uint64(packet[20:28]) & 0xffffffffffff
	port := binary.LittleEndian.Uint32(body[4:8])
	if port == 0 {
		port = 6444
	}
	if id == 0 || port > 65535 {
		return Device{}, errors.New("invalid discovery ID or port")
	}
	model := strings.Trim(string(body[17:25]), "\x00 ")
	return Device{id, netip.AddrPortFrom(address, uint16(port)), model, byte(kind), version}, nil
}
