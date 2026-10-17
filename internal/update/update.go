// Package update spreads new NetFix versions between agents. A build is a
// netfix.exe plus a manifest {version, sha256, size, sig}; the signature is
// Ed25519 over the version and hash, made with the release key that stays on
// the build machine. Agents only install an update that is signed by the key
// compiled into them, is strictly newer than what they run, and whose bytes
// hash to the signed value — so a peer (or anyone on the LAN) can relay
// updates but never forge or downgrade one.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PublicKey is the base64 Ed25519 release key, stamped by build.ps1 via
// -ldflags "-X netfix/internal/update.PublicKey=…". Empty = updates disabled.
var PublicKey = ""

const (
	ManifestName = "netfix.manifest.json"
	maxSize      = 128 << 20 // refuse absurd payloads
	chunkSize    = 512 << 10 // stays well under the 1 MiB peer frame after base64
)

// Manifest describes one signed build.
type Manifest struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Sig     string `json:"sig"`
}

func signedMessage(version, sha string) []byte {
	return []byte("netfix-update\n" + version + "\n" + strings.ToLower(sha))
}

// Sign produces the manifest for an exe's bytes.
func Sign(priv ed25519.PrivateKey, version string, exe []byte) Manifest {
	sum := sha256.Sum256(exe)
	sha := hex.EncodeToString(sum[:])
	return Manifest{
		Version: version,
		SHA256:  sha,
		Size:    int64(len(exe)),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, signedMessage(version, sha))),
	}
}

// Verify checks the manifest signature and version format.
func (m Manifest) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("no release key compiled in — updates disabled")
	}
	if _, _, err := Parse(m.Version); err != nil {
		return err
	}
	if m.Size <= 0 || m.Size > maxSize {
		return fmt.Errorf("bad size %d", m.Size)
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || !ed25519.Verify(pub, signedMessage(m.Version, m.SHA256), sig) {
		return errors.New("signature does not match the release key")
	}
	return nil
}

// ParsePublicKey decodes a base64 key ("" → nil).
func ParsePublicKey(s string) ed25519.PublicKey {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

// Parse reads "MAJOR.MINOR".
func Parse(v string) (major, minor int, err error) {
	a, b, ok := strings.Cut(strings.TrimSpace(v), ".")
	if !ok {
		return 0, 0, fmt.Errorf("version %q is not MAJOR.MINOR", v)
	}
	if major, err = strconv.Atoi(a); err != nil || major < 0 {
		return 0, 0, fmt.Errorf("version %q is not MAJOR.MINOR", v)
	}
	if minor, err = strconv.Atoi(b); err != nil || minor < 0 {
		return 0, 0, fmt.Errorf("version %q is not MAJOR.MINOR", v)
	}
	return major, minor, nil
}

// Compare returns -1, 0 or 1. Numeric per part, so 1.10 > 1.9; unparsable
// versions sort lowest.
func Compare(a, b string) int {
	am, an, ea := Parse(a)
	bm, bn, eb := Parse(b)
	switch {
	case ea != nil && eb != nil:
		return 0
	case ea != nil:
		return -1
	case eb != nil:
		return 1
	case am != bm:
		return sign(am - bm)
	default:
		return sign(an - bn)
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// Next returns the next minor version: 1.0 → 1.1 → … → 1.9 → 1.10.
func Next(v string) (string, error) {
	major, minor, err := Parse(v)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%d", major, minor+1), nil
}

// Caller is the peer RPC client (peer.Client satisfies it).
type Caller interface {
	Call(ctx context.Context, method string, params any, out any) error
}

// Logger matches the agent logger.
type Logger interface {
	Info(src, format string, args ...any)
	Warn(src, format string, args ...any)
}

// Status is what the UI shows about updating.
type Status struct {
	State    string `json:"state"` // idle | downloading | installing | restarting | failed
	Version  string `json:"version,omitempty"`
	From     string `json:"from,omitempty"`
	Progress int    `json:"progress,omitempty"` // percent
	Error    string `json:"error,omitempty"`
	At       int64  `json:"at,omitempty"`
}

// Manager owns this agent's exe: it serves it to peers and replaces it with
// newer signed builds.
type Manager struct {
	Current string
	pub     ed25519.PublicKey
	exe     string
	lg      Logger

	// Restart is called after a new exe is in place; it must restart the
	// agent (service exit + SCM restart, or re-exec in console mode).
	Restart func()
	// OnStatus, if set, is told about every status change (live UI).
	OnStatus func(Status)

	mu     sync.Mutex
	own    *Manifest // verified manifest of the running exe, nil if none
	busy   bool
	status Status
}

// New loads the manifest next to exe and keeps it only if it is validly
// signed and matches the running exe's bytes.
func New(current, exe, publicKey string, lg Logger) *Manager {
	m := &Manager{Current: current, pub: ParsePublicKey(publicKey), exe: exe, lg: lg, status: Status{State: "idle"}}
	m.loadOwn()
	return m
}

func (m *Manager) loadOwn() {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(m.exe), ManifestName))
	if err != nil {
		return
	}
	var man Manifest
	if json.Unmarshal(b, &man) != nil || man.Verify(m.pub) != nil || man.Version != m.Current {
		m.lg.Warn("update", "ignoring manifest next to %s (unsigned, wrong key or wrong version)", m.exe)
		return
	}
	data, err := os.ReadFile(m.exe)
	if err != nil || hashHex(data) != strings.ToLower(man.SHA256) {
		m.lg.Warn("update", "manifest does not match the running exe — not serving updates")
		return
	}
	m.own = &man
}

// Enabled reports whether a release key is compiled in.
func (m *Manager) Enabled() bool { return len(m.pub) == ed25519.PublicKeySize }

// Status returns the current update state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

func (m *Manager) setStatus(s Status) {
	s.At = time.Now().UnixMilli()
	m.mu.Lock()
	m.status = s
	hook := m.OnStatus
	m.mu.Unlock()
	if hook != nil {
		hook(s)
	}
}

// Info is the "update.info" RPC: the signed manifest of the running exe.
func (m *Manager) Info() (Manifest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.own == nil {
		return Manifest{}, errors.New("this agent has no signed build to share")
	}
	return *m.own, nil
}

// Chunk is the "update.chunk" RPC: a slice of the running exe.
func (m *Manager) Chunk(offset, length int64) ([]byte, error) {
	if _, err := m.Info(); err != nil {
		return nil, err
	}
	if length <= 0 || length > chunkSize || offset < 0 {
		return nil, fmt.Errorf("bad chunk request")
	}
	f, err := os.Open(m.exe)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// Offer reports whether a peer at version v is worth pulling from.
func (m *Manager) Offer(v string) bool {
	if !m.Enabled() || Compare(v, m.Current) <= 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.busy
}

// Pull downloads, verifies and installs the peer's build. Only one pull runs
// at a time.
func (m *Manager) Pull(ctx context.Context, from string, c Caller) error {
	m.mu.Lock()
	if m.busy {
		m.mu.Unlock()
		return errors.New("update already in progress")
	}
	m.busy = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.busy = false
		m.mu.Unlock()
	}()

	var man Manifest
	if err := c.Call(ctx, "update.info", nil, &man); err != nil {
		return m.fail(man.Version, from, fmt.Errorf("update.info: %w", err))
	}
	if err := m.accept(man); err != nil {
		return m.fail(man.Version, from, err)
	}
	m.lg.Info("update", "downloading %s from %s (%d bytes)", man.Version, from, man.Size)

	data := make([]byte, 0, man.Size)
	for off := int64(0); off < man.Size; {
		n := min(int64(chunkSize), man.Size-off)
		var part []byte // JSON []byte travels as base64
		if err := c.Call(ctx, "update.chunk", map[string]int64{"offset": off, "length": n}, &part); err != nil {
			return m.fail(man.Version, from, fmt.Errorf("chunk at %d: %w", off, err))
		}
		if len(part) == 0 {
			return m.fail(man.Version, from, fmt.Errorf("empty chunk at %d", off))
		}
		data = append(data, part...)
		off += int64(len(part))
		m.setStatus(Status{State: "downloading", Version: man.Version, From: from, Progress: int(100 * off / man.Size)})
	}
	return m.install(data, man, from)
}

// StageFile installs a signed build from disk (exe + manifest beside it) —
// used by build.ps1 to hand a fresh build to the local agent.
func (m *Manager) StageFile(exePath string) error {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(exePath), ManifestName))
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	var man Manifest
	if err := json.Unmarshal(b, &man); err != nil {
		return err
	}
	if err := m.accept(man); err != nil {
		return err
	}
	data, err := os.ReadFile(exePath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if m.busy {
		m.mu.Unlock()
		return errors.New("update already in progress")
	}
	m.busy = true
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.busy = false; m.mu.Unlock() }()
	return m.install(data, man, "local build")
}

func (m *Manager) accept(man Manifest) error {
	if err := man.Verify(m.pub); err != nil {
		return err
	}
	if Compare(man.Version, m.Current) <= 0 {
		return fmt.Errorf("version %s is not newer than %s", man.Version, m.Current)
	}
	return nil
}

func (m *Manager) fail(version, from string, err error) error {
	m.setStatus(Status{State: "failed", Version: version, From: from, Error: err.Error()})
	m.lg.Warn("update", "update %s from %s failed: %v", version, from, err)
	return err
}

// install verifies the bytes and swaps them in: the running exe is renamed
// (Windows allows that) to .old, the new one takes its place, then Restart.
func (m *Manager) install(data []byte, man Manifest, from string) error {
	if int64(len(data)) != man.Size || hashHex(data) != strings.ToLower(man.SHA256) {
		return m.fail(man.Version, from, errors.New("downloaded bytes do not match the signed hash"))
	}
	m.setStatus(Status{State: "installing", Version: man.Version, From: from, Progress: 100})

	dir := filepath.Dir(m.exe)
	staged := filepath.Join(dir, "netfix.exe.new")
	old := m.exe + ".old"
	if err := os.WriteFile(staged, data, 0o755); err != nil {
		return m.fail(man.Version, from, err)
	}
	_ = os.Remove(old)
	if err := os.Rename(m.exe, old); err != nil {
		_ = os.Remove(staged)
		return m.fail(man.Version, from, fmt.Errorf("move running exe aside: %w", err))
	}
	if err := os.Rename(staged, m.exe); err != nil {
		_ = os.Rename(old, m.exe) // put the working build back
		return m.fail(man.Version, from, fmt.Errorf("place new exe: %w", err))
	}
	mb, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, ManifestName), mb, 0o644); err != nil {
		m.lg.Warn("update", "writing manifest: %v", err)
	}
	m.lg.Info("update", "installed %s (from %s) — restarting", man.Version, from)
	m.setStatus(Status{State: "restarting", Version: man.Version, From: from, Progress: 100})
	if m.Restart != nil {
		go m.Restart()
	}
	return nil
}

// CleanupOld removes the previous exe once the new one has run for a while.
func (m *Manager) CleanupOld() { _ = os.Remove(m.exe + ".old") }

func hashHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
