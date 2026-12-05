package cve

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseOCIReference(t *testing.T) {
	registry, repository, reference, err := parseOCIReference("ghcr.io/aquasecurity/trivy-db:2")
	if err != nil {
		t.Fatal(err)
	}
	if registry != "ghcr.io" || repository != "aquasecurity/trivy-db" || reference != "2" {
		t.Fatalf("parsed OCI reference = %q %q %q", registry, repository, reference)
	}
	if _, _, _, err := parseOCIReference("http://ghcr.io/aquasecurity/trivy-db:2"); err == nil {
		t.Fatal("accepted a URL in place of an OCI reference")
	}
}

func TestExtractTrivyLayer(t *testing.T) {
	next := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	metadata := []byte(`{"Version":2,"NextUpdate":"` + next.Format(time.RFC3339) + `"}`)
	compressed := trivyArchive(t, []struct {
		name string
		data []byte
	}{{"db/trivy.db", []byte("sqlite-database")}, {"db/metadata.json", metadata}})
	database, gotMetadata, err := extractTrivyLayer(compressed)
	if err != nil {
		t.Fatal(err)
	}
	if string(database) != "sqlite-database" || string(gotMetadata) != string(metadata) {
		t.Fatal("archive extraction returned different database or metadata bytes")
	}
	if _, _, err := extractTrivyLayer(trivyArchive(t, []struct {
		name string
		data []byte
	}{{"trivy.db", []byte("db only")}})); err == nil {
		t.Fatal("accepted an archive without metadata.json")
	}
}

func TestReplaceTrivyDirectoryAtomically(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "security", "trivy")
	now := time.Date(2026, 11, 27, 10, 30, 0, 0, time.UTC)
	metadata := []byte(`{"Version":2,"NextUpdate":"2026-11-28T00:00:00Z"}`)
	if err := replaceTrivyDirectory(directory, []byte("new database"), metadata, now); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"trivy.db": "new database", "metadata.json": string(metadata), ".last_updated": now.Format(time.RFC3339) + "\n"} {
		got, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(directory + ".previous"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback directory remains: %v", err)
	}
}

func trivyArchive(t *testing.T, entries []struct {
	name string
	data []byte
}) []byte {
	t.Helper()
	var compressed bytes.Buffer
	gzipWriter := gzip.NewWriter(&compressed)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		if err := tarWriter.WriteHeader(&tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}
