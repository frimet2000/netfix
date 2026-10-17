// Package log provides a thread-safe logger that keeps a ring buffer for the
// UI console and mirrors entries to a rotating file.
package log

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Level string

const (
	Debug Level = "debug"
	Info  Level = "info"
	Warn  Level = "warn"
	Error Level = "error"
)

type Entry struct {
	Time    time.Time `json:"time"`
	Level   Level     `json:"level"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
}

type Logger struct {
	mu       sync.RWMutex
	buf      []Entry
	max      int
	file     *os.File
	filePath string
	hook     func(Entry)
}

func New(dataDir string, max int) *Logger {
	l := &Logger{buf: make([]Entry, 0, 64), max: max}
	if dataDir != "" {
		_ = os.MkdirAll(dataDir, 0o755)
		l.filePath = filepath.Join(dataDir, "netfix.log")
		f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			l.file = f
		}
	}
	return l
}

// SetHook registers a sink (the event bus) that forwards every entry live.
func (l *Logger) SetHook(h func(Entry)) {
	l.mu.Lock()
	l.hook = h
	l.mu.Unlock()
}

func (l *Logger) log(lv Level, source, format string, args ...any) {
	e := Entry{
		Time:    time.Now(),
		Level:   lv,
		Source:  source,
		Message: fmt.Sprintf(format, args...),
	}
	l.mu.Lock()
	l.buf = append(l.buf, e)
	if len(l.buf) > l.max {
		l.buf = l.buf[len(l.buf)-l.max:]
	}
	if l.file != nil {
		_, _ = fmt.Fprintf(l.file, "%s [%s] [%s] %s\n",
			e.Time.Format("2006-01-02 15:04:05"),
			string(e.Level), e.Source, e.Message)
	}
	h := l.hook
	l.mu.Unlock()
	if h != nil {
		h(e)
	}
}

func (l *Logger) Debug(source, format string, args ...any) { l.log(Debug, source, format, args...) }
func (l *Logger) Info(source, format string, args ...any)  { l.log(Info, source, format, args...) }
func (l *Logger) Warn(source, format string, args ...any)  { l.log(Warn, source, format, args...) }
func (l *Logger) Error(source, format string, args ...any) { l.log(Error, source, format, args...) }

// Tail returns up to n most recent entries, oldest first.
func (l *Logger) Tail(n int) []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if n <= 0 || n > len(l.buf) {
		n = len(l.buf)
	}
	out := make([]Entry, n)
	copy(out, l.buf[len(l.buf)-n:])
	return out
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}