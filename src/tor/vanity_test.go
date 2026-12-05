package tor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cretz/bine/torutil"
	"github.com/cretz/bine/torutil/ed25519"
)

func TestIdleVanitySnapshotContainsOnlyState(t *testing.T) {
	data, err := json.Marshal(NewVanitySearch(t.TempDir()).Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"state":"idle"}` {
		t.Fatalf("idle snapshot = %s, want only the idle state", data)
	}
}

func TestVanityCandidateStorageAndImportValidation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "tor", "vanity")
	search := NewVanitySearch(filepath.Dir(filepath.Dir(root)))
	pair, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	address := torutil.OnionServiceIDFromV3PublicKey(pair.PublicKey()) + ".onion"
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeVanityCandidate(root, address, pair.PrivateKey(), pair.PublicKey()); err != nil {
		t.Fatal(err)
	}
	candidates, err := search.Candidates()
	if err != nil || len(candidates) != 1 || candidates[0] != address {
		t.Fatalf("candidates=%v err=%v", candidates, err)
	}
	gotAddress, privateKey, err := search.Candidate("")
	if err != nil || gotAddress != address || len(privateKey) != 64 {
		t.Fatalf("candidate address=%q keylen=%d err=%v", gotAddress, len(privateKey), err)
	}
	info, err := os.Stat(filepath.Join(root, address, "hs_ed25519_secret_key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("private key permissions=%v", info.Mode().Perm())
	}
	importDir := filepath.Join(t.TempDir(), "import")
	if err := os.Mkdir(importDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(importDir, "hs_ed25519_secret_key"), append([]byte(torV3SecretHeader), pair.PrivateKey()...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(importDir, "hs_ed25519_public_key"), append([]byte(torV3PublicHeader), pair.PublicKey()...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(importDir, "hostname"), []byte(address+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	validatedAddress, validatedKey, err := ReadKeyDirectory(importDir)
	if err != nil || validatedAddress != address || string(validatedKey) != string(pair.PrivateKey()) {
		t.Fatalf("validated address=%q err=%v", validatedAddress, err)
	}
	if err := os.WriteFile(filepath.Join(importDir, "hostname"), []byte(strings.Repeat("a", 56)+".onion\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadKeyDirectory(importDir); err == nil {
		t.Fatal("mismatched hostname was accepted")
	}
}

func TestVanitySearchRejectsInvalidInputAndCanStop(t *testing.T) {
	search := NewVanitySearch(t.TempDir())
	if err := search.Start("INVALID", 1); err == nil {
		t.Fatal("uppercase prefix was accepted")
	}
	if err := search.Start("abcdefgh", 1); err == nil {
		t.Fatal("overlong prefix was accepted")
	}
	if err := search.Start("abc", 1); err != nil {
		t.Fatal(err)
	}
	if err := search.Start("def", 1); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("concurrent search error=%v", err)
	}
	if !search.Stop() {
		t.Fatal("active search was not stopped")
	}
	if search.Snapshot().State != "idle" {
		t.Fatalf("stopped search state=%q", search.Snapshot().State)
	}
}
