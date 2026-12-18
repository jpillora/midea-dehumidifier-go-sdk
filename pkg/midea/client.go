package midea

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	query       = 3
	write       = 2
	MinHumidity = 35
	MaxHumidity = 85
)

// State is the latest A1 status. Optional measurements are nil if unavailable.
type State struct {
	Power          bool     `json:"power"`
	TargetHumidity int      `json:"target_humidity"`
	Humidity       *int     `json:"humidity"`
	Temperature    *float64 `json:"temperature"`
	TankFull       *bool    `json:"tank_full"`
	ModeCode       byte     `json:"mode_code"`
	FanCode        byte     `json:"fan_code"`

	protocolVersion                       byte
	childLock, options, swing, waterLevel byte
}

// Settings contains the requested changes. A nil field preserves the setting
// read from the appliance immediately before sending a write.
type Settings struct {
	Power          *bool
	TargetHumidity *int
}

// Client reads and controls Midea v3 dehumidifiers. It serializes transactions
// because A1 writes include fields copied from the latest status.
type Client struct {
	device     Device
	token, key []byte
	lock       chan struct{}
}

func NewClient(device Device, tokenHex, keyHex string) (*Client, error) {
	if device.Protocol != 3 || device.Type != DehumidifierType || device.ID == 0 ||
		!device.Endpoint.IsValid() || !device.Endpoint.Addr().Is4() || device.Endpoint.Port() == 0 {
		return nil, errors.New("a Midea v3 A1 device ID and IPv4 endpoint are required")
	}
	token, err := hex.DecodeString(strings.TrimSpace(tokenHex))
	if err != nil || len(token) != 64 {
		return nil, errors.New("Midea LAN token must be 128 hexadecimal characters")
	}
	key, err := hex.DecodeString(strings.TrimSpace(keyHex))
	if err != nil || len(key) != 32 {
		return nil, errors.New("Midea LAN key must be 64 hexadecimal characters")
	}
	return &Client{device: device, token: token, key: key, lock: make(chan struct{}, 1)}, nil
}

func (c *Client) ReadState(ctx context.Context) (State, error) {
	return c.transaction(ctx, Settings{})
}

func (c *Client) SetPower(ctx context.Context, on bool) (State, error) {
	return c.Update(ctx, Settings{Power: &on})
}

func (c *Client) SetHumidity(ctx context.Context, percent int) (State, error) {
	return c.Update(ctx, Settings{TargetHumidity: &percent})
}

func (c *Client) Update(ctx context.Context, settings Settings) (State, error) {
	if h := settings.TargetHumidity; h != nil && (*h < MinHumidity || *h > MaxHumidity) {
		return State{}, fmt.Errorf("target humidity must be between %d and %d percent", MinHumidity, MaxHumidity)
	}
	return c.transaction(ctx, settings)
}

func (c *Client) transaction(ctx context.Context, settings Settings) (State, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case c.lock <- struct{}{}:
		defer func() { <-c.lock }()
	case <-ctx.Done():
		return State{}, ctx.Err()
	}

	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp4", c.device.Endpoint.String())
	if err != nil {
		return State{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return State{}, err
	}

	if _, err := conn.Write(encodeV3(v3Handshake, 0, c.token, nil)); err != nil {
		return State{}, fmt.Errorf("send Midea handshake: %w", err)
	}
	kind, reply, err := readV3(conn, nil)
	if err != nil {
		return State{}, fmt.Errorf("read Midea handshake: %w", err)
	}
	if err := requireResponse(kind, v3HandshakeReply); err != nil {
		return State{}, fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	session, err := deriveSessionKey(reply, c.key)
	if err != nil {
		return State{}, err
	}
	read := func(seq uint16, protocol byte) (State, error) {
		body := make([]byte, 20)
		copy(body, []byte{0x41, 0x81, 0, 0xff})
		return c.exchange(conn, session, seq, protocol, query, body)
	}
	state, err := read(0, 0)
	if err != nil {
		return State{}, err
	}
	if (settings.Power == nil || *settings.Power == state.Power) &&
		(settings.TargetHumidity == nil || *settings.TargetHumidity == state.TargetHumidity) {
		return state, nil
	}
	if settings.Power != nil {
		state.Power = *settings.Power
	}
	if settings.TargetHumidity != nil {
		state.TargetHumidity = *settings.TargetHumidity
	}
	if err := c.send(conn, session, 1, state.protocolVersion, write, state.writeBody()); err != nil {
		return State{}, err
	}
	return read(2, state.protocolVersion)
}

func (c *Client) send(conn net.Conn, key []byte, seq uint16, protocol, kind byte, body []byte) error {
	message := command(protocol, kind, byte(seq+1), body)
	packet := encodeV3(v3Request, seq, wrapInner(c.device.ID, message), key)
	_, err := conn.Write(packet)
	return err
}

func (c *Client) exchange(conn net.Conn, key []byte, seq uint16, protocol, kind byte, body []byte) (State, error) {
	if err := c.send(conn, key, seq, protocol, kind, body); err != nil {
		return State{}, err
	}
	for {
		responseType, reply, err := readV3(conn, key)
		if err != nil {
			return State{}, err
		}
		if err := requireResponse(responseType, v3Response); err != nil {
			return State{}, err
		}
		frame, err := unwrapInner(reply)
		if err != nil {
			return State{}, err
		}
		if len(frame) == 0 {
			continue
		}
		if len(frame) < 12 || frame[0] != 0xaa || frame[2] != DehumidifierType ||
			int(frame[1])+1 != len(frame) || sum(frame[1:]) != 0 {
			return State{}, errors.New("invalid A1 appliance frame")
		}
		switch frame[9] {
		case 6, 10:
			return State{}, errors.New("Midea dehumidifier rejected the command")
		case kind:
			return parseState(frame[8], frame[10:len(frame)-1])
		}
	}
}

func command(protocol, kind, serial byte, body []byte) []byte {
	out := []byte{0xaa, byte(len(body) + 12), DehumidifierType, 0, 0, 0, 0, 0, protocol, kind}
	out = append(out, body...)
	out = append(out, serial)
	out = append(out, crc(out[10:]))
	return append(out, -sum(out[1:]))
}

func sum(data []byte) byte {
	var sum byte
	for _, x := range data {
		sum += x
	}
	return sum
}

func crc(data []byte) byte {
	var checksum byte
	for _, x := range data {
		checksum ^= x
		for range 8 {
			low := checksum & 1
			checksum >>= 1
			if low == 1 {
				checksum ^= 0x8c
			}
		}
	}
	return checksum
}

func parseState(protocol byte, body []byte) (State, error) {
	if len(body) < 20 || body[0] == 0xb0 || body[0] == 0xb1 || body[0] == 0xb5 {
		return State{}, errors.New("unexpected A1 status payload")
	}
	s := State{
		Power: body[1]&1 != 0, ModeCode: body[2] & 15, FanCode: body[3] & 127,
		TargetHumidity: int(body[7]), protocolVersion: protocol,
		childLock: body[8] & 0x80, options: body[9] & 0x58, swing: (body[19] & 0x20) >> 2,
		waterLevel: body[15],
	}
	if humidity := int(body[16]); humidity <= 100 {
		s.Humidity = &humidity
	}
	if body[17] != 0xff {
		celsius := (float64(body[17]) - 50) / 2
		s.Temperature = &celsius
	}
	if s.waterLevel > 0 && s.waterLevel <= 100 && body[10] != 0xff {
		full := body[10]&127 >= s.waterLevel
		s.TankFull = &full
	}
	return s, nil
}

func (s State) writeBody() []byte {
	body := make([]byte, 21)
	body[0], body[1], body[2], body[3] = 0x48, 2, s.ModeCode, s.FanCode
	if s.Power {
		body[1] |= 1
	}
	body[7], body[8], body[9], body[10], body[13] = byte(s.TargetHumidity), s.childLock, s.options, s.swing, s.waterLevel
	return body
}
