package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

type nopLogger struct{}

func (nopLogger) Info(string, string, ...any)  {}
func (nopLogger) Warn(string, string, ...any)  {}
func (nopLogger) Debug(string, string, ...any) {}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// startServer runs a peer server whose handler echoes params back, or fails
// for method "fail".
func startServer(t *testing.T, key []byte) string {
	t.Helper()
	port := freePort(t)
	h := func(ctx context.Context, method string, params json.RawMessage) (any, error) {
		switch method {
		case "fail":
			return nil, errors.New("boom")
		case "slow":
			time.Sleep(50 * time.Millisecond)
		}
		var v map[string]any
		_ = json.Unmarshal(params, &v)
		return map[string]any{"method": method, "echo": v}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := NewServer(port, key, Hello{Kind: "hello", Name: "SRV"}, h, nopLogger{})
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func TestDeriveKey(t *testing.T) {
	if DeriveKey("", "a", "b") != nil {
		t.Fatal("empty secret must yield nil key (plaintext mode)")
	}
	k1 := DeriveKey("s3cret", "a", "b")
	k2 := DeriveKey("s3cret", "x", "y")
	if len(k1) != 32 {
		t.Fatalf("key len = %d, want 32", len(k1))
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("both ends must derive the same key regardless of node IDs")
	}
	if bytes.Equal(k1, DeriveKey("other", "a", "b")) {
		t.Fatal("different secrets produced the same key")
	}
}

func TestSealUnseal(t *testing.T) {
	key := DeriveKey("pw", "", "")
	msg := []byte(`{"hello":"עולם"}`)
	ct := seal(key, msg)
	if bytes.Contains(ct, msg) {
		t.Fatal("ciphertext contains plaintext")
	}
	pt, err := unseal(key, ct)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("roundtrip failed: %v %q", err, pt)
	}
	if _, err := unseal(DeriveKey("wrong", "", ""), ct); err == nil {
		t.Fatal("wrong key must fail authentication")
	}
	ct[len(ct)-1] ^= 1
	if _, err := unseal(key, ct); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	if _, err := unseal(key, []byte{1, 2}); err == nil {
		t.Fatal("short ciphertext must fail")
	}
}

func TestRPCRoundtrip(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  []byte
	}{
		{"plaintext", nil},
		{"encrypted", DeriveKey("shared-key", "", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startServer(t, tc.key)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cl, err := Dial(ctx, addr, tc.key, Hello{Kind: "hello", Name: "CLI"}, nopLogger{})
			if err != nil {
				t.Fatal(err)
			}
			defer cl.Close()

			var out struct {
				Method string         `json:"method"`
				Echo   map[string]any `json:"echo"`
			}
			if err := cl.Call(ctx, "diag", map[string]any{"x": "y"}, &out); err != nil {
				t.Fatal(err)
			}
			if out.Method != "diag" || out.Echo["x"] != "y" {
				t.Fatalf("unexpected response %+v", out)
			}
			if err := cl.Call(ctx, "fail", nil, nil); err == nil || err.Error() != "boom" {
				t.Fatalf("handler error not propagated: %v", err)
			}
		})
	}
}

func TestKeyMismatchRejected(t *testing.T) {
	addr := startServer(t, DeriveKey("A", "", ""))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cl, err := Dial(ctx, addr, DeriveKey("B", "", ""), Hello{Kind: "hello", Name: "CLI"}, nopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err := cl.Call(ctx, "diag", nil, nil); err == nil {
		t.Fatal("call with mismatched key must not succeed")
	}
}

// Concurrent calls over one connection: the pipeline runs remote diag, SMB
// probe and fixes in parallel, so responses must not collide or interleave.
func TestConcurrentCalls(t *testing.T) {
	key := DeriveKey("k", "", "")
	addr := startServer(t, key)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := Dial(ctx, addr, key, Hello{Kind: "hello", Name: "CLI"}, nopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()

	const n = 50
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var out struct {
				Echo map[string]any `json:"echo"`
			}
			if err := cl.Call(ctx, "slow", map[string]any{"i": float64(i)}, &out); err != nil {
				errs <- fmt.Errorf("call %d: %w", i, err)
				return
			}
			if out.Echo["i"] != float64(i) {
				errs <- fmt.Errorf("call %d got response for %v", i, out.Echo["i"])
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// A paired server talks to an unpaired peer only for the whitelisted,
// harmless methods (heartbeat + signed update download).
func TestPairedServerPlainWhitelist(t *testing.T) {
	addr := startServer(t, DeriveKey("paired", "", ""))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := Dial(ctx, addr, nil, Hello{Kind: "hello", Name: "OLD"}, nopLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var out map[string]any
	if err := cl.Call(ctx, "ping", nil, &out); err != nil || out["method"] != "ping" {
		t.Fatalf("plain ping must work: %v %v", err, out)
	}
	for _, m := range []string{"fix.run", "account.apply", "diag.run", "shares.list", "pair.set"} {
		if err := cl.Call(ctx, m, nil, nil); err == nil {
			t.Errorf("%s must be refused on an unencrypted connection", m)
		}
	}
}
