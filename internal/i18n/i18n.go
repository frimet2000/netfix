// Package i18n carries user-facing text in every UI language. The agent
// produces both strings; the browser picks one, so switching language never
// needs a new diagnostic run. English is the default.
package i18n

import (
	"encoding/json"
	"fmt"
)

// Text is one message in English and Hebrew. It serialises as
// {"en":"…","he":"…"}.
type Text struct {
	EN string `json:"en"`
	HE string `json:"he"`
}

// T builds a bilingual message.
func T(en, he string) Text { return Text{EN: en, HE: he} }

// Tf formats both languages with the same arguments.
func Tf(en, he string, args ...any) Text {
	return Text{EN: fmt.Sprintf(en, args...), HE: fmt.Sprintf(he, args...)}
}

// Raw wraps language-neutral text (command output, error strings, IPs).
func Raw(s string) Text { return Text{EN: s, HE: s} }

// String returns the English text (logs, errors).
func (t Text) String() string { return t.EN }

// IsZero reports whether no text is set.
func (t Text) IsZero() bool { return t.EN == "" && t.HE == "" }

// UnmarshalJSON also accepts a plain string, so snapshots from agents built
// before bilingual text still decode.
func (t *Text) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*t = Raw(s)
		return nil
	}
	type plain Text
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*t = Text(p)
	return nil
}
