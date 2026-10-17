// Package smbprobe speaks raw SMB2 directly over TCP/445 without going
// through Windows APIs: it performs an SMB2 NEGOTIATE and classifies what
// came back. This lets the tool see exactly why a share refused a machine —
// dialect, signing requirements and transport-level failures — independent
// of the OS stack.
package smbprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Result of a single probe.
type Result struct {
	Target          string        `json:"target"`
	Reachable       bool          `json:"reachable"`
	Dialect         string        `json:"dialect"`    // negotiated dialect, e.g. "3.1.1"
	SigningRequired bool          `json:"signingRequired"`
	SigningEnabled  bool          `json:"signingEnabled"`
	LatencyMs       int64         `json:"latencyMs"`
	NTSTATUS        string        `json:"ntStatus,omitempty"`
	Error           string        `json:"error,omitempty"`
	Class           string        `json:"class"` // ok | refused | timeout | reset | not-smb | error
}

// Probe performs an SMB2 negotiate against host:445 (or given port).
func Probe(ctx context.Context, addr string, timeout time.Duration) Result {
	res := Result{Target: addr, Class: "error"}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Error = err.Error()
		res.Class = classifyDial(err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		res.Error = err.Error()
		return res
	}

	req := buildNegotiate()
	if _, err := conn.Write(req); err != nil {
		res.Error = err.Error()
		res.Class = classifyIO(err)
		return res
	}

	// NetBIOS header: 4 bytes (1 type + 3 length), then SMB2 header.
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		res.Error = err.Error()
		res.Class = classifyIO(err)
		return res
	}
	if hdr[0] != 0x00 && hdr[0] != 0x85 { // 0x85 = session message over SMB3 direct
		res.Class = "not-smb"
		res.Error = fmt.Sprintf("unexpected NB header type 0x%02x", hdr[0])
		return res
	}
	length := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if length <= 0 || length > 1<<20 {
		res.Class = "not-smb"
		res.Error = fmt.Sprintf("bad frame length %d", length)
		return res
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(conn, body); err != nil {
		res.Error = err.Error()
		res.Class = classifyIO(err)
		return res
	}
	res.LatencyMs = time.Since(start).Milliseconds()
	if res.LatencyMs == 0 {
		res.LatencyMs = 1 // sub-millisecond loopback still took *some* time
	}
	res.Reachable = true

	if err := parseNegotiate(body, &res); err != nil {
		res.Class = "error"
		res.Error = err.Error()
		return res
	}
	return res
}

// buildNegotiate builds an SMB2 NEGOTIATE offering dialects 2.0.2..3.0.2.
// NB: 3.1.1 is deliberately NOT offered — it requires a PreauthIntegrity
// negotiate context; without one Windows answers STATUS_INVALID_PARAMETER.
func buildNegotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}

	// Negotiate request body: 36 bytes fixed + 2 bytes per dialect.
	body := make([]byte, 36+2*len(dialects))
	binary.LittleEndian.PutUint16(body[0:2], 36)              // StructureSize
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(dialects))) // DialectCount
	binary.LittleEndian.PutUint16(body[4:6], 1)               // SecurityMode: signing enabled
	binary.LittleEndian.PutUint16(body[6:8], 0)               // Reserved (2 bytes)
	binary.LittleEndian.PutUint32(body[8:12], 0)              // Capabilities
	for i := 12; i < 28; i++ {
		body[i] = byte(i) // ClientGuid placeholder
	}
	binary.LittleEndian.PutUint32(body[28:32], 0) // NegotiateContextOffset
	// body[32:36]: NegotiateContextCount + Reserved2 stay zero (no 3.1.1 ctx)
	off := 36
	for _, d := range dialects {
		binary.LittleEndian.PutUint16(body[off:off+2], d)
		off += 2
	}

	// The SMB2 header is always 64 bytes and StructureSize must read 64.
	header := make([]byte, 64)
	copy(header[0:4], []byte{0xFE, 'S', 'M', 'B'}) // ProtocolId
	binary.LittleEndian.PutUint16(header[4:6], 64)  // StructureSize
	// header[6:8] CreditCharge = 0
	// header[8:12] Status = 0
	binary.LittleEndian.PutUint16(header[12:14], 0)  // Command = NEGOTIATE (0)
	binary.LittleEndian.PutUint16(header[14:16], 32) // CreditRequest
	// header[16:24] Flags + NextCommand = 0
	binary.LittleEndian.PutUint64(header[24:32], 0) // MessageId = 0
	// ProcessId / TreeId / Signature stay zero for a pre-session negotiate

	frame := append(header, body...)
	nb := make([]byte, 4)
	nb[0] = 0x00
	nb[1] = byte(len(frame) >> 16)
	nb[2] = byte(len(frame) >> 8)
	nb[3] = byte(len(frame))
	return append(nb, frame...)
}

// parseNegotiate extracts dialect + signing flags from an SMB2 response.
func parseNegotiate(body []byte, res *Result) error {
	if len(body) < 64 {
		return errors.New("short SMB2 response")
	}
	if body[0] != 0xFE || body[1] != 'S' || body[2] != 'M' || body[3] != 'B' {
		return errors.New("not an SMB2 signature")
	}
	status := binary.LittleEndian.Uint32(body[8:12])
	if status != 0 {
		res.NTSTATUS = fmt.Sprintf("0x%08X", status)
		res.Error = ntStatusName(status)
		res.Class = "error"
		return nil
	}
	if len(body) < 70 {
		return errors.New("short negotiate response")
	}
	// Response layout: 64-byte header, then StructureSize(2)@64,
	// SecurityMode(2)@66, DialectRevision(2)@68, NegotiateContextCount(2)@70.
	secMode := binary.LittleEndian.Uint16(body[66:68])
	dialect := binary.LittleEndian.Uint16(body[68:70])
	res.SigningEnabled = secMode&0x0001 != 0
	res.SigningRequired = secMode&0x0002 != 0
	res.Dialect = dialectName(dialect)
	res.Class = "ok"
	return nil
}

// ntStatusName maps the common failures to something a human can act on.
func ntStatusName(st uint32) string {
	switch st {
	case 0xC00000BB:
		return "STATUS_NOT_SUPPORTED — the server only speaks SMB1 (or offers no SMB2 dialect)"
	case 0xC0000022:
		return "STATUS_ACCESS_DENIED — NEGOTIATE refused by signing/security policy"
	case 0xC0000001:
		return "STATUS_UNSUCCESSFUL"
	case 0xC0000015:
		return "STATUS_INVALID_PARAMETER"
	case 0xC0000225:
		return "STATUS_NOT_FOUND"
	default:
		return fmt.Sprintf("NTSTATUS %s", fmt.Sprintf("0x%08X", st))
	}
}

func dialectName(d uint16) string {
	switch d {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	case 0x00FF:
		return "wildcard"
	default:
		return fmt.Sprintf("0x%04X", d)
	}
}

func classifyDial(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, errors.New("refused")) {
		return "refused"
	}
	msg := err.Error()
	switch {
	case contains(msg, "refused"):
		return "refused"
	case contains(msg, "timeout") || contains(msg, "timed out"):
		return "timeout"
	case contains(msg, "reset"):
		return "reset"
	default:
		return "error"
	}
}

func classifyIO(err error) string {
	msg := err.Error()
	switch {
	case contains(msg, "timeout") || contains(msg, "deadline"):
		return "timeout"
	case contains(msg, "reset"):
		return "reset"
	case contains(msg, "pipe"):
		return "reset"
	default:
		return "error"
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}