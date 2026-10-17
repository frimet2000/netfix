package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeSrc(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readVersion(t *testing.T, file string) string {
	t.Helper()
	var st state
	b, _ := os.ReadFile(file)
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st.Version
}

// 1.0 on the first build, unchanged on a rebuild, +0.1 per real change;
// tests, CRLF churn and build output never bump.
func TestBumpOnlyOnSourceChange(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "version.json")
	writeSrc(t, root, "go.mod", "module x\n")
	writeSrc(t, root, "internal/a/a.go", "package a\n")

	steps := []struct {
		change func()
		want   string
	}{
		{func() {}, "1.0"},
		{func() {}, "1.0"},
		{func() { writeSrc(t, root, "internal/a/a.go", "package a\n\nvar X = 1\n") }, "1.1"},
		{func() { writeSrc(t, root, "internal/a/a_test.go", "package a\n") }, "1.1"},
		{func() { writeSrc(t, root, "internal/a/a.go", "package a\r\n\r\nvar X = 1\r\n") }, "1.1"},
		{func() { writeSrc(t, root, "cmd/setup/payload/netfix.exe", "binary") }, "1.1"},
		{func() { writeSrc(t, root, "internal/api/ui/app.js", "x()") }, "1.2"},
	}
	for i, s := range steps {
		s.change()
		if err := bump(file, root); err != nil {
			t.Fatal(err)
		}
		if got := readVersion(t, file); got != s.want {
			t.Fatalf("step %d: version %s, want %s", i, got, s.want)
		}
	}
}
