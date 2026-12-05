package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/audit"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/server"
)

func TestCleanupIPBlocksRemovesExpiredAndAllowlistedEntries(t *testing.T) {
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(parent, "wordList-ipblock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	store, err := database.OpenSQLite(filepath.Join(directory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	logger, err := audit.Open(filepath.Join(directory, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	server.SetAuditLogger(logger)
	server.SetAuditCategories(true, true, true, true)
	t.Cleanup(func() {
		server.SetAuditLogger(nil)
		if err := logger.Close(); err != nil {
			t.Errorf("close audit logger: %v", err)
		}
	})
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for _, ip := range []string{"192.0.2.1", "192.0.2.9", "198.51.100.7"} {
		if _, err := store.AddTemporaryIPBlock(context.Background(), ip, "request flood", now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddTemporaryIPBlock(context.Background(), "198.51.100.8", "request flood", now.Add(-2*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	deleted, err := cleanupIPBlocks(context.Background(), store, []config.IPListEntry{{CIDR: "192.0.2.0/24"}}, now)
	if err != nil || deleted != 3 {
		t.Fatalf("cleanup deleted=%d, err=%v; want 3", deleted, err)
	}
	remaining, err := store.ListIPBlocks(context.Background())
	if err != nil || len(remaining) != 1 || remaining[0].IP != "198.51.100.7" {
		t.Fatalf("remaining blocks = %#v, err=%v", remaining, err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var unblocked int
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		var entry struct {
			Event string `json:"event"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Event == "security.ip_unblocked" {
			unblocked++
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if unblocked != 3 {
		t.Fatalf("security.ip_unblocked events=%d, want 3", unblocked)
	}
}
