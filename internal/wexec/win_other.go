//go:build !windows

package wexec

import "syscall"

func hideWindow() *syscall.SysProcAttr { return nil }
