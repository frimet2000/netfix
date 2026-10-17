package smbprobe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// fakeSMB answers one connection with the given SMB2 body (NetBIOS-framed).
func fakeSMB(t *testing.T, reply func(req []byte) []byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
		req := make([]byte, n)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		_, _ = c.Write(reply(req))
	}()
	return ln.Addr().String()
}

func negotiateResponse(status uint32, secMode, dialect uint16) []byte {
	body := make([]byte, 64+65)
	copy(body[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(body[4:6], 64)
	binary.LittleEndian.PutUint32(body[8:12], status)
	binary.LittleEndian.PutUint16(body[64:66], 65)
	binary.LittleEndian.PutUint16(body[66:68], secMode)
	binary.LittleEndian.PutUint16(body[68:70], dialect)
	nb := []byte{0, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(nb, body...)
}

func TestBuildNegotiateWellFormed(t *testing.T) {
	f := buildNegotiate()
	n := int(f[1])<<16 | int(f[2])<<8 | int(f[3])
	if f[0] != 0 || n != len(f)-4 {
		t.Fatalf("bad NetBIOS header: type=%d len=%d actual=%d", f[0], n, len(f)-4)
	}
	smb := f[4:]
	if string(smb[0:4]) != "\xfeSMB" {
		t.Fatal("missing SMB2 protocol id")
	}
	if binary.LittleEndian.Uint16(smb[4:6]) != 64 {
		t.Fatal("header StructureSize must be 64")
	}
	if binary.LittleEndian.Uint16(smb[12:14]) != 0 {
		t.Fatal("command must be NEGOTIATE")
	}
	if binary.LittleEndian.Uint16(smb[64:66]) != 36 {
		t.Fatal("negotiate StructureSize must be 36")
	}
	if cnt := binary.LittleEndian.Uint16(smb[66:68]); cnt != 4 || len(smb) != 64+36+2*4 {
		t.Fatalf("dialect count %d / len %d", cnt, len(smb))
	}
}

func TestProbeOKSigningRequired(t *testing.T) {
	addr := fakeSMB(t, func(req []byte) []byte {
		if string(req[0:4]) != "\xfeSMB" {
			t.Error("server got non-SMB2 request")
		}
		return negotiateResponse(0, 0x0003, 0x0302)
	})
	r := Probe(context.Background(), addr, 2*time.Second)
	if r.Class != "ok" || !r.Reachable {
		t.Fatalf("want ok/reachable, got %+v", r)
	}
	if r.Dialect != "3.0.2" || !r.SigningRequired || !r.SigningEnabled {
		t.Fatalf("parse mismatch: %+v", r)
	}
}

func TestProbeNTStatus(t *testing.T) {
	addr := fakeSMB(t, func([]byte) []byte { return negotiateResponse(0xC0000022, 0, 0) })
	r := Probe(context.Background(), addr, 2*time.Second)
	if r.Class != "error" || r.NTSTATUS != "0xC0000022" || !r.Reachable {
		t.Fatalf("want ACCESS_DENIED error, got %+v", r)
	}
}

func TestProbeNotSMB(t *testing.T) {
	addr := fakeSMB(t, func([]byte) []byte { return []byte("HTTP/1.1 400 Bad\r\n\r\n") })
	r := Probe(context.Background(), addr, 2*time.Second)
	if r.Class != "not-smb" {
		t.Fatalf("want not-smb, got %+v", r)
	}
}

func TestProbeRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	r := Probe(context.Background(), addr, 2*time.Second)
	if r.Reachable || r.Class != "refused" {
		t.Fatalf("want refused, got %+v", r)
	}
}

func TestProbeTimeout(t *testing.T) {
	// Server accepts but never replies.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			c.Close()
		}
	}()
	r := Probe(context.Background(), ln.Addr().String(), 300*time.Millisecond)
	if r.Class != "timeout" {
		t.Fatalf("want timeout, got %+v", r)
	}
}
