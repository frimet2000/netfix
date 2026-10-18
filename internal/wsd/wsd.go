// Package wsd sends the WS-Discovery probe that Windows' "Network" view uses
// to find computers, and reports who answered. A computer that does not
// answer is missing under "Computer" for everyone else.
package wsd

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// Computer is one answer to the probe.
type Computer struct {
	IP        string `json:"ip"`
	Name      string `json:"name"`
	Workgroup string `json:"workgroup,omitempty"`
}

var multicast = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func probeMessage() []byte {
	return []byte(`<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
		`xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07">` +
		`<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>` +
		`<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>` +
		`<wsa:MessageID>urn:uuid:` + uuid() + `</wsa:MessageID></soap:Header>` +
		`<soap:Body><wsd:Probe><wsd:Types>pub:Computer</wsd:Types></wsd:Probe></soap:Body></soap:Envelope>`)
}

// <pub:Computer>NAME/Workgroup:WORKGROUP</pub:Computer> (prefix may vary)
var computerTag = regexp.MustCompile(`<[A-Za-z0-9]*:?Computer>([^<]+)</[A-Za-z0-9]*:?Computer>`)

// ParseComputer extracts name and workgroup from a ProbeMatch body.
func ParseComputer(body string) (name, workgroup string) {
	m := computerTag.FindStringSubmatch(body)
	if m == nil {
		return "", ""
	}
	v := m[1]
	name, rest, _ := strings.Cut(v, "/")
	if _, wg, ok := strings.Cut(rest, ":"); ok {
		workgroup = wg
	}
	return strings.TrimSpace(name), strings.TrimSpace(workgroup)
}

// Probe multicasts the probe from localIP and collects answers for wait.
func Probe(ctx context.Context, localIP string, wait time.Duration) ([]Computer, error) {
	laddr := &net.UDPAddr{IP: net.ParseIP(localIP)}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	msg := probeMessage()
	// WS-Discovery over UDP is lossy by design: send twice.
	for i := 0; i < 2; i++ {
		if _, err := conn.WriteToUDP(msg, multicast); err != nil {
			return nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	deadline := time.Now().Add(wait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	seen := map[string]Computer{}
	buf := make([]byte, 64*1024)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		name, wg := ParseComputer(string(buf[:n]))
		if name == "" {
			continue
		}
		seen[from.IP.String()] = Computer{IP: from.IP.String(), Name: name, Workgroup: wg}
	}
	out := make([]Computer, 0, len(seen))
	for _, c := range seen {
		out = append(out, c)
	}
	return out, nil
}
