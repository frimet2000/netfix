//go:build windows

package wexec

import (
	"encoding/base64"
	"syscall"
	"unicode/utf16"
)

func hideWindow() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}

func utf16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, r := range u {
		b[i*2] = byte(r)
		b[i*2+1] = byte(r >> 8)
	}
	return b
}

func stdBase64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }