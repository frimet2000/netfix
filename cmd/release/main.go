// release is the build-machine side of auto-update, driven by build.ps1:
//
//	release keygen                 create the signing key once; print the public key
//	release version                bump version.json when the source changed; print it
//	release sign -version V EXE    write netfix.manifest.json next to EXE
//
// The private key lives outside the repo (%USERPROFILE%\.netfix by default).
// Agents trust only builds signed by it: back it up — a lost key means
// installed computers can no longer be updated automatically.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"netfix/internal/update"
)

const firstVersion = "1.0"

func defaultKeyPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".netfix", "update-signing.key")
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		fsKey := flag.NewFlagSet("keygen", flag.ExitOnError)
		key := fsKey.String("key", defaultKeyPath(), "private key file")
		_ = fsKey.Parse(os.Args[2:])
		err = keygen(*key)
	case "version":
		fsV := flag.NewFlagSet("version", flag.ExitOnError)
		file := fsV.String("file", "version.json", "version state file")
		root := fsV.String("root", ".", "source root")
		_ = fsV.Parse(os.Args[2:])
		err = bump(*file, *root)
	case "sign":
		fsS := flag.NewFlagSet("sign", flag.ExitOnError)
		key := fsS.String("key", defaultKeyPath(), "private key file")
		ver := fsS.String("version", "", "version of the exe")
		_ = fsS.Parse(os.Args[2:])
		if fsS.NArg() != 1 || *ver == "" {
			usage()
		}
		err = signExe(*key, *ver, fsS.Arg(0))
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: release keygen | version | sign -version V netfix.exe")
	os.Exit(2)
}

// ---- keys ----

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s is not a NetFix signing key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func keygen(path string) error {
	priv, err := loadKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(priv.Seed())), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "created signing key %s — back it up\n", path)
	} else if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)))
	return nil
}

// ---- versions ----

type state struct {
	Version    string `json:"version"`
	SourceHash string `json:"sourceHash"`
}

// bump compares the source hash with version.json: unchanged → same version,
// changed → next minor (1.0 → 1.1), missing → 1.0.
func bump(file, root string) error {
	hash, err := sourceHash(root)
	if err != nil {
		return err
	}
	var st state
	b, err := os.ReadFile(file)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		st = state{Version: firstVersion, SourceHash: hash}
		fmt.Fprintf(os.Stderr, "first build: version %s\n", st.Version)
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
		if st.SourceHash != hash {
			next, err := update.Next(st.Version)
			if err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "source changed: %s -> %s\n", st.Version, next)
			st = state{Version: next, SourceHash: hash}
		} else {
			fmt.Fprintf(os.Stderr, "no source change: staying at %s\n", st.Version)
		}
	}
	out, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(file, append(out, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Println(st.Version)
	return nil
}

// sourceHash covers everything that ends up in the binary: Go sources (not
// tests), the embedded UI, go.mod/go.sum. Line endings are normalised so a
// CRLF checkout does not count as a change.
func sourceHash(root string) (string, error) {
	var files []string
	for _, f := range []string{"go.mod", "go.sum"} {
		if _, err := os.Stat(filepath.Join(root, f)); err == nil {
			files = append(files, f)
		}
	}
	for _, dir := range []string{"cmd", "internal"} {
		if _, err := os.Stat(filepath.Join(root, dir)); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == "cmd/setup/payload" {
					return filepath.SkipDir // build output, not source
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(p))
			if strings.HasSuffix(p, "_test.go") || (ext != ".go" && ext != ".html" && ext != ".css" && ext != ".js") {
				return nil
			}
			files = append(files, rel)
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	sort.Strings(files)
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
		if err != nil {
			return "", err
		}
		b = []byte(strings.ReplaceAll(string(b), "\r\n", "\n"))
		fmt.Fprintf(h, "%s\x00%d\x00", f, len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---- signing ----

func signExe(keyPath, version, exe string) error {
	if _, _, err := update.Parse(version); err != nil {
		return err
	}
	priv, err := loadKey(keyPath)
	if err != nil {
		return fmt.Errorf("signing key: %w (run: release keygen)", err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	man := update.Sign(priv, version, data)
	b, _ := json.MarshalIndent(man, "", "  ")
	out := filepath.Join(filepath.Dir(exe), update.ManifestName)
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "signed %s as %s → %s\n", exe, version, out)
	return nil
}
