package discord

import (
	"fmt"
	"net"
	"time"
)

// VoiceRelay keeps a UDP socket warm to reduce DPI-triggered drops during Discord voice.
type VoiceRelay struct {
	RemoteAddr string
	MTU        int
}

func NewVoiceRelay(remote string) *VoiceRelay {
	return &VoiceRelay{RemoteAddr: remote, MTU: 1200}
}

func (v *VoiceRelay) KeepAlive(stop <-chan struct{}) error {
	raddr, err := net.ResolveUDPAddr("udp", v.RemoteAddr)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	probe := []byte{0x80, 0xC8, 0x00, 0x06}

	for {
		select {
		case <-stop:
			return nil
		case <-ticker.C:
			if _, err := conn.Write(probe); err != nil {
				return fmt.Errorf("voice keepalive failed: %w", err)
			}
		}
	}
}

func (v *VoiceRelay) Clamp(payload []byte) []byte {
	if len(payload) <= v.MTU {
		return payload
	}
	return payload[:v.MTU]
}
