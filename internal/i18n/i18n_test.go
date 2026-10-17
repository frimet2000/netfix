package i18n

import (
	"encoding/json"
	"testing"
)

func TestJSONRoundTrip(t *testing.T) {
	in := Tf("%d issues", "%d בעיות", 3)
	b, err := json.Marshal(in)
	if err != nil || string(b) != `{"en":"3 issues","he":"3 בעיות"}` {
		t.Fatalf("marshal: %s %v", b, err)
	}
	var out Text
	if err := json.Unmarshal(b, &out); err != nil || out != in {
		t.Fatalf("unmarshal: %+v %v", out, err)
	}
}

func TestLegacyPlainString(t *testing.T) {
	var out Text
	if err := json.Unmarshal([]byte(`"old agent title"`), &out); err != nil {
		t.Fatal(err)
	}
	if out.EN != "old agent title" || out.HE != "old agent title" {
		t.Fatalf("got %+v", out)
	}
}
