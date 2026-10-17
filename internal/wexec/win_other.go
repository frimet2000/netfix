//go:build !windows

package wexec

import "syscall"

func hideWindow() *syscall.SysProcAttr { return nil }

func utf16LE(s string) []byte { return []byte(s) }

func stdBase64(b []byte) string { return "" }