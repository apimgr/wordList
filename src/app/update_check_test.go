package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/database"
	"github.com/apimgr/wordList/src/update"
)

func TestScheduledUpdateCheckUsesReleaseLookupAndPropagatesLookupFailure(t *testing.T) {
	if scheduledUpdateCheck(&config.ServerConfig{}, nil, nil, false, nil) == nil {
		t.Fatal("scheduled update check returned a nil task")
	}
	wantErr := errors.New("release lookup failed")
	check := scheduledUpdateCheckUsing(&config.ServerConfig{}, nil, nil, false, nil, func(context.Context, string, string, int64, int, time.Time) (*update.Release, error) {
		return nil, wantErr
	})
	if err := check(); !errors.Is(err, wantErr) {
		t.Fatalf("scheduled update lookup error = %v, want %v", err, wantErr)
	}
}

func TestScheduledUpdateCheckPersistsNotificationVersion(t *testing.T) {
	parent := filepath.Join(os.TempDir(), "apimgr")
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	tmp, err := os.MkdirTemp(parent, "wordList-XXXXXX")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	store, err := database.OpenSQLite(filepath.Join(tmp, "db", "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}

	cfg := &config.ServerConfig{}
	cfg.Server.Update.Branch = "stable"
	version := "v2.0.0"
	lookupCalls := 0
	findRelease := func(context.Context, string, string, int64, int, time.Time) (*update.Release, error) {
		lookupCalls++
		return &update.Release{TagName: version, PublishedAt: time.Now().UTC()}, nil
	}
	check := scheduledUpdateCheckUsing(cfg, store, nil, false, make(chan struct{}, 1), findRelease)
	if err := check(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	stored, err := store.AppSecret(context.Background(), lastNotifiedUpdateKey)
	if err != nil || stored != version {
		t.Fatalf("persisted notification version = %q, %v", stored, err)
	}
	if lookupCalls != 2 {
		t.Fatalf("release lookup calls = %d, want 2", lookupCalls)
	}
	version = "v2.1.0"
	if err := check(); err != nil {
		t.Fatal(err)
	}
	stored, err = store.AppSecret(context.Background(), lastNotifiedUpdateKey)
	if err != nil || stored != version {
		t.Fatalf("updated notification version = %q, %v", stored, err)
	}
}
