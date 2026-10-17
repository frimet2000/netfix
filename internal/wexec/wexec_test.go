package wexec

import (
	"encoding/json"
	"testing"
)

func TestNormalizeJSONSingleObject(t *testing.T) {
	var rows []struct{ Name string }
	out := normalizeJSON(`{"Name":"a"}`, &rows)
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 || rows[0].Name != "a" {
		t.Fatalf("single object not wrapped: %q %v %v", out, rows, err)
	}
	var obj struct{ Name string }
	if got := normalizeJSON(`{"Name":"a"}`, &obj); got != `{"Name":"a"}` {
		t.Fatalf("struct target must be untouched, got %q", got)
	}
	if got := normalizeJSON(`[{"Name":"a"}]`, &rows); got != `[{"Name":"a"}]` {
		t.Fatalf("array must be untouched, got %q", got)
	}
}
