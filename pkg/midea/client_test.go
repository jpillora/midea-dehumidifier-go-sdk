package midea

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestA1Transaction(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	token := bytes.Repeat([]byte{0x25}, 64)
	key := bytes.Repeat([]byte{0x30}, 32)
	seed := bytes.Repeat([]byte{0x10}, 32)
	session := bytes.Repeat([]byte{0x20}, 32)
	device := Device{ID: 42, Endpoint: listener.Addr().(*net.TCPAddr).AddrPort(), Type: DehumidifierType, Protocol: 3}
	client, err := NewClient(device, hex.EncodeToString(token), hex.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			finished <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		finished <- serveA1(conn, device.ID, token, key, seed, session)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	state, err := client.SetHumidity(ctx, 55)
	if err != nil {
		t.Fatal(err)
	}
	if state.TargetHumidity != 55 || !state.Power || state.Humidity == nil || *state.Humidity != 58 ||
		state.Temperature == nil || *state.Temperature != 24 || state.TankFull == nil || !*state.TankFull {
		t.Fatalf("unexpected A1 readback: %+v", state)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if _, err := client.SetHumidity(ctx, 86); err == nil {
		t.Fatal("accepted an invalid humidity setpoint")
	}
}

func serveA1(conn net.Conn, id uint64, token, key, seed, session []byte) error {
	kind, data, err := readV3(conn, nil)
	if err != nil || kind != v3Handshake || !bytes.Equal(data, token) {
		return fmt.Errorf("invalid handshake: %v", err)
	}
	block, _ := aes.NewCipher(key)
	encrypted := make([]byte, 32)
	cipher.NewCBCEncrypter(block, zeroIV[:]).CryptBlocks(encrypted, seed)
	digest := sha256.Sum256(seed)
	reply := encodeV3(v3HandshakeReply, 0, append(encrypted, digest[:]...), nil)
	// Deliberately split the TCP response into fragmented writes.
	for _, fragment := range [][]byte{reply[:3], reply[3:19], reply[19:]} {
		if _, err := conn.Write(fragment); err != nil {
			return err
		}
	}
	const humidity, roomTemperature = 58, 98
	status := make([]byte, 22)
	status[0], status[1], status[2], status[3], status[7] = 0xc8, 1, 4, 80, 50
	status[8], status[9], status[10] = 0x80, 0xd8, 75
	status[15], status[16], status[17], status[19] = 75, humidity, roomTemperature, 0x20
	for i, want := range []byte{query, write, query} {
		kind, packet, err := readV3(conn, session)
		if err != nil || kind != v3Request {
			return fmt.Errorf("invalid request: %v", err)
		}
		message, err := unwrapInner(packet)
		if err != nil || len(message) < 30 || message[9] != want {
			return fmt.Errorf("unexpected A1 frame %x: %v", message, err)
		}
		if want == write {
			payload := message[10:]
			if payload[0] != 0x48 || payload[1] != 3 || payload[2] != 4 || payload[3] != 80 ||
				payload[7] != 55 || payload[8] != 0x80 || payload[9] != 0x58 || payload[10] != 8 || payload[13] != 75 {
				return fmt.Errorf("settings were not preserved: %x", payload)
			}
			status[7] = payload[7]
		}
		message = command(0, want, byte(i+1), status)
		_, err = conn.Write(encodeV3(v3Response, uint16(i), wrapInner(id, message), session))
		if err != nil {
			return err
		}
	}
	return nil
}

func TestV3RejectsCorruptSignature(t *testing.T) {
	key := make([]byte, 32)
	packet := encodeV3(v3Response, 3, []byte("test"), key)
	packet[len(packet)-1] ^= 1
	if _, _, err := readV3(bytes.NewReader(packet), key); err == nil {
		t.Fatal("accepted corrupted signature")
	}
}

func TestDiscoveryPacketLength(t *testing.T) {
	probe, err := hex.DecodeString(discoveryProbe)
	if err != nil || len(probe) != 72 {
		t.Fatalf("invalid discovery probe: %v, %d bytes", err, len(probe))
	}
	if _, err := parseDiscovery(netip.MustParseAddr("192.0.2.1"), []byte{0x83, 0x70}); err == nil {
		t.Fatal("accepted truncated discovery message")
	}
}
