package midea

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	v3Handshake      = 0
	v3HandshakeReply = 1
	v3Response       = 3
	v3Request        = 6
)

var protocolSalt = []byte("xhdiwjnchekd4d512chdjx5d8e4c394D2D7S")
var protocolKey = md5.Sum(protocolSalt)
var zeroIV [aes.BlockSize]byte

func ecb(data []byte, encrypt bool) []byte {
	block, _ := aes.NewCipher(protocolKey[:])
	output := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		if encrypt {
			block.Encrypt(output[i:], data[i:i+aes.BlockSize])
		} else {
			block.Decrypt(output[i:], data[i:i+aes.BlockSize])
		}
	}
	return output
}

func decryptInner(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid Midea inner ciphertext length")
	}
	plain := ecb(data, false)
	n := int(plain[len(plain)-1])
	if n == 0 || n > aes.BlockSize {
		return nil, errors.New("invalid Midea inner padding")
	}
	for _, b := range plain[len(plain)-n:] {
		if b != byte(n) {
			return nil, errors.New("invalid Midea inner padding")
		}
	}
	return plain[:len(plain)-n], nil
}

func wrapInner(id uint64, command []byte) []byte {
	padding := aes.BlockSize - len(command)%aes.BlockSize
	encrypted := ecb(append(bytes.Clone(command), bytes.Repeat([]byte{byte(padding)}, padding)...), true)
	packet := make([]byte, 40, 56+len(encrypted))
	copy(packet, []byte{0x5a, 0x5a, 1, 0x11, 0, 0, 0x20})
	binary.LittleEndian.PutUint16(packet[4:6], uint16(56+len(encrypted)))
	now := time.Now().UTC()
	fields := []int{now.Nanosecond() / 10_000_000, now.Second(), now.Minute(), now.Hour(),
		now.Day(), int(now.Month()), now.Year() % 100, now.Year() / 100}
	for i, field := range fields {
		packet[12+i] = byte(field)
	}
	binary.LittleEndian.PutUint64(packet[20:28], id)
	packet = append(packet, encrypted...)
	signature := md5.Sum(append(bytes.Clone(packet), protocolSalt...))
	return append(packet, signature[:]...)
}

func unwrapInner(data []byte) ([]byte, error) {
	if len(data) < 56 || data[0] != 0x5a || data[1] != 0x5a ||
		int(binary.LittleEndian.Uint16(data[4:6])) != len(data) {
		return nil, errors.New("invalid Midea inner packet")
	}
	if data[3] == 0x10 || len(data) == 56 {
		return nil, nil
	}
	return decryptInner(data[40 : len(data)-16])
}

func signature(header, plain []byte) []byte {
	h := sha256.New()
	h.Write(header)
	h.Write(plain)
	return h.Sum(nil)
}

func encodeV3(kind byte, seq uint16, payload []byte, key []byte) []byte {
	header := []byte{0x83, 0x70, 0, 0, 0x20, kind}
	plain := binary.BigEndian.AppendUint16(nil, seq)
	plain = append(plain, payload...)
	binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)))
	if kind == v3Request || kind == v3Response {
		padding := (aes.BlockSize - len(plain)%aes.BlockSize) % aes.BlockSize
		random := make([]byte, padding)
		rand.Read(random)
		plain = append(plain, random...)
		header[5] |= byte(padding << 4)
		binary.BigEndian.PutUint16(header[2:4], uint16(len(payload)+padding+sha256.Size))
		tag := signature(header, plain)
		block, _ := aes.NewCipher(key)
		cipher.NewCBCEncrypter(block, zeroIV[:]).CryptBlocks(plain, plain)
		plain = append(plain, tag...)
	}
	return append(header, plain...)
}

func readV3(r io.Reader, key []byte) (byte, []byte, error) {
	var header [6]byte
	nread, err := io.ReadFull(r, header[:])
	if nread >= 5 && string(header[:5]) == "ERROR" {
		return 0, nil, ErrAuthentication
	}
	if err != nil {
		return 0, nil, err
	}
	if header[0] != 0x83 || header[1] != 0x70 || header[4] != 0x20 {
		return 0, nil, errors.New("invalid Midea v3 header")
	}
	n := int(binary.BigEndian.Uint16(header[2:4])) + 2
	if n > 4096 {
		return 0, nil, errors.New("Midea v3 frame exceeds 4096 bytes")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return 0, nil, err
	}
	kind := header[5] & 0xf
	if kind == v3Response || kind == v3Request {
		count := len(data) - sha256.Size
		padding := int(header[5] >> 4)
		if count < 2+padding || count%aes.BlockSize != 0 || len(key) != 32 {
			return 0, nil, errors.New("invalid Midea encrypted frame")
		}
		plain, tag := data[:count], data[count:]
		block, _ := aes.NewCipher(key)
		cipher.NewCBCDecrypter(block, zeroIV[:]).CryptBlocks(plain, plain)
		if subtle.ConstantTimeCompare(signature(header[:], plain), tag) != 1 {
			return 0, nil, errors.New("Midea v3 signature mismatch")
		}
		data = plain[:count-padding]
	}
	return kind, data[2:], nil
}

// ErrAuthentication means the appliance did not accept its LAN credentials.
var ErrAuthentication = errors.New("Midea LAN authentication failed; verify the device token and key")

func deriveSessionKey(response, key []byte) ([]byte, error) {
	if len(response) != 64 {
		return nil, ErrAuthentication
	}
	plain := bytes.Clone(response[:32])
	block, _ := aes.NewCipher(key)
	cipher.NewCBCDecrypter(block, zeroIV[:]).CryptBlocks(plain, plain)
	tag := sha256.Sum256(plain)
	if subtle.ConstantTimeCompare(tag[:], response[32:]) != 1 {
		return nil, ErrAuthentication
	}
	for i := range plain {
		plain[i] ^= key[i]
	}
	return plain, nil
}

func requireResponse(kind, expected byte) error {
	if kind != expected {
		return fmt.Errorf("unexpected Midea v3 response type %#x", kind)
	}
	return nil
}
