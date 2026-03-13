package dpi

import (
	"bytes"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type Handler struct {
	splitPoints  []int
	mutateHeader bool
	rnd          *rand.Rand
}

func New(splitPoints []int, mutateHeader bool) *Handler {
	return &Handler{
		splitPoints:  splitPoints,
		mutateHeader: mutateHeader,
		rnd:          rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// TransformHTTPRequest mutates Host header case and returns request chunks.
func (h *Handler) TransformHTTPRequest(in []byte) [][]byte {
	payload := in
	if h.mutateHeader {
		payload = h.randomizeHostHeaderCase(payload)
	}
	return h.fragment(payload)
}

// TransformRawTCPPacket parses a raw packet using gopacket and applies HTTP payload mutations.
func (h *Handler) TransformRawTCPPacket(raw []byte) ([][]byte, error) {
	packet := gopacket.NewPacket(raw, layers.LayerTypeIPv4, gopacket.Lazy)
	if network := packet.NetworkLayer(); network == nil {
		return nil, fmt.Errorf("missing network layer")
	}
	if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
		tcp := tcpLayer.(*layers.TCP)
		if len(tcp.Payload) == 0 {
			return nil, fmt.Errorf("empty TCP payload")
		}
		return h.TransformHTTPRequest(tcp.Payload), nil
	}
	return nil, fmt.Errorf("not a TCP packet")
}

func (h *Handler) fragment(payload []byte) [][]byte {
	if len(payload) < 2 || len(h.splitPoints) == 0 {
		return [][]byte{payload}
	}
	chunks := make([][]byte, 0, len(h.splitPoints)+1)
	start := 0
	for _, p := range h.splitPoints {
		if p <= start || p >= len(payload) {
			continue
		}
		chunks = append(chunks, append([]byte(nil), payload[start:p]...))
		start = p
	}
	chunks = append(chunks, append([]byte(nil), payload[start:]...))
	return chunks
}

func (h *Handler) randomizeHostHeaderCase(payload []byte) []byte {
	lines := bytes.Split(payload, []byte("\r\n"))
	for i, line := range lines {
		lower := strings.ToLower(string(line))
		if strings.HasPrefix(lower, "host:") {
			parts := bytes.SplitN(line, []byte(":"), 2)
			if len(parts) != 2 {
				continue
			}
			header := []byte("Host")
			for j := range header {
				if h.rnd.Intn(2) == 0 {
					header[j] = byte(strings.ToLower(string(header[j]))[0])
				}
			}
			lines[i] = append(append([]byte(nil), header...), append([]byte(":"), parts[1]...)...)
			break
		}
	}
	return bytes.Join(lines, []byte("\r\n"))
}

func SendChunks(conn net.Conn, chunks [][]byte) error {
	for _, chunk := range chunks {
		if _, err := conn.Write(chunk); err != nil {
			return err
		}
		time.Sleep(8 * time.Millisecond)
	}
	return nil
}
