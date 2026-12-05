package remotelog

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/config"
)

func TestLokiPushUsesJSONAndRedactsConfiguredSecrets(t *testing.T) {
	requests := make(chan []byte, 1)
	collector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Loki request method/content type = %s/%q", request.Method, request.Header.Get("Content-Type"))
		}
		data, err := io.ReadAll(request.Body)
		if err != nil {
			t.Errorf("read Loki request: %v", err)
		}
		requests <- data
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	settings := config.RemoteLogsConfig{Loki: config.RemoteLokiConfig{
		Enabled: true, PushURL: collector.URL + "/loki/api/v1/push", BatchSize: 10,
		FlushInterval: "1s", QueueCapacity: 4, Auth: config.RemoteLokiAuth{Type: "none"},
		Labels: map[string]string{"service": "wordList", "environment": "test", "path": "/not-a-label"},
	}}
	manager, err := New(settings, t.TempDir(), "wordList", []string{"configured-secret"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.Publish("error", "error", time.Unix(10, 20), `authorization=Bearer token-value configured-secret`)
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	var body []byte
	select {
	case body = <-requests:
	case <-time.After(2 * time.Second):
		t.Fatal("Loki batch was not sent")
	}
	var payload struct {
		Streams []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"streams"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode Loki batch: %v", err)
	}
	if len(payload.Streams) != 1 || len(payload.Streams[0].Values) != 1 {
		t.Fatalf("unexpected Loki batch: %s", body)
	}
	stream := payload.Streams[0]
	if stream.Stream["service"] != "wordList" || stream.Stream["environment"] != "test" || stream.Stream["level"] != "error" {
		t.Fatalf("Loki labels = %#v", stream.Stream)
	}
	if _, exists := stream.Stream["path"]; exists {
		t.Fatalf("high-cardinality label was forwarded: %#v", stream.Stream)
	}
	if stream.Values[0][0] != strconv.FormatInt(time.Unix(10, 20).UnixNano(), 10) {
		t.Fatalf("Loki timestamp = %q", stream.Values[0][0])
	}
	if strings.Contains(string(body), "token-value") || strings.Contains(string(body), "configured-secret") || !strings.Contains(string(body), "REDACTED") {
		t.Fatalf("Loki payload did not redact credentials: %s", body)
	}
}

func TestLokiURLRejectsCredentialsAndQuery(t *testing.T) {
	for _, endpoint := range []string{
		"https://user:password@logs.example/loki/api/v1/push", // trufflehog:ignore -- fake credentialed URL for validation coverage
		"https://logs.example/loki/api/v1/push?token=secret", // trufflehog:ignore -- fake token query for validation coverage
	} {
		settings := config.RemoteLogsConfig{Loki: config.RemoteLokiConfig{Enabled: true, PushURL: endpoint, BatchSize: 1, FlushInterval: "1s", QueueCapacity: 1, Auth: config.RemoteLokiAuth{Type: "none"}}}
		manager, err := New(settings, t.TempDir(), "wordList", nil, nil, nil)
		if err == nil {
			_ = manager.Close()
			t.Errorf("remote Loki URL containing credential material was accepted: %s", endpoint)
			continue
		}
		status := manager.LokiStatus()
		if !status.Enabled || status.State != "error" || status.LastFailureCode == nil || *status.LastFailureCode != "configuration_invalid" {
			t.Errorf("invalid configured Loki status = %#v", status)
		}
		_ = manager.Close()
	}
}

func TestRemoteQueueDropsNewestWithoutBlockingAndCountsMetric(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	collector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started <- struct{}{}
		<-release
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer collector.Close()
	warnings := make(chan string, 2)
	settings := config.RemoteLogsConfig{Loki: config.RemoteLokiConfig{
		Enabled: true, PushURL: collector.URL + "/loki/api/v1/push", BatchSize: 1,
		FlushInterval: "1s", QueueCapacity: 1, Auth: config.RemoteLokiAuth{Type: "none"},
		Labels: map[string]string{"service": "wordList"},
	}}
	var dropped uint64
	manager, err := New(settings, t.TempDir(), "wordList", nil, func(message string) { warnings <- message }, func(count uint64) { dropped += count })
	if err != nil {
		t.Fatal(err)
	}
	manager.Publish("server", "info", time.Now(), "first")
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start the first Loki request")
	}
	manager.Publish("server", "info", time.Now(), "queued")
	start := time.Now()
	manager.Publish("server", "info", time.Now(), "drop-newest")
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Publish blocked for %s", elapsed)
	}
	if manager.DroppedEvents() != 1 || dropped != 1 {
		t.Fatalf("drop count manager/metric = %d/%d", manager.DroppedEvents(), dropped)
	}
	select {
	case warning := <-warnings:
		if !strings.Contains(warning, "queue is full") {
			t.Fatalf("queue warning = %q", warning)
		}
	case <-time.After(time.Second):
		t.Fatal("queue drop warning was not emitted")
	}
	close(release)
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSyslogUDPAndTCPFraming(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		manager := newSyslogTestManager(t, listener.LocalAddr().String(), "udp")
		manager.Publish("error", "error", time.Now().UTC(), "line one\nline two")
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
		_ = listener.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, 4096)
		count, _, err := listener.ReadFrom(buffer)
		if err != nil {
			t.Fatal(err)
		}
		message := string(buffer[:count])
		if !strings.HasPrefix(message, "<11>1 ") || !strings.Contains(message, "line one line two") {
			t.Fatalf("RFC 5424 UDP message = %q", message)
		}
	})
	t.Run("tcp octet counting", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()
		messageChannel := make(chan string, 1)
		go func() {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				messageChannel <- "accept error: " + acceptErr.Error()
				return
			}
			defer func() { _ = connection.Close() }()
			reader := bufio.NewReader(connection)
			prefix, readErr := reader.ReadString(' ')
			if readErr != nil {
				messageChannel <- "prefix error: " + readErr.Error()
				return
			}
			length, parseErr := strconv.Atoi(strings.TrimSpace(prefix))
			if parseErr != nil {
				messageChannel <- "length error: " + parseErr.Error()
				return
			}
			payload := make([]byte, length)
			if _, readErr := io.ReadFull(reader, payload); readErr != nil {
				messageChannel <- "payload error: " + readErr.Error()
				return
			}
			messageChannel <- fmt.Sprintf("%d %s", length, payload)
		}()
		manager := newSyslogTestManager(t, listener.Addr().String(), "tcp")
		manager.Publish("server", "info", time.Now().UTC(), "tcp-record")
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case message := <-messageChannel:
			if !strings.Contains(message, "<14>1 ") || !strings.HasSuffix(message, "tcp-record") {
				t.Fatalf("RFC 6587 frame = %q", message)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("TCP syslog frame was not received")
		}
	})
}

func newSyslogTestManager(t *testing.T, address, transport string) *Manager {
	t.Helper()
	settings := config.RemoteLogsConfig{Syslog: config.RemoteSyslogConfig{
		Enabled: true, Address: address, Transport: transport, AppName: "wordList", Facility: "user", QueueCapacity: 4,
	}}
	manager, err := New(settings, t.TempDir(), "wordList", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func TestRFC5424IncludesEscapedStructuredData(t *testing.T) {
	settings := config.RemoteSyslogConfig{AppName: "wordList", Facility: "user"}
	event := Event{Category: "security]", Level: "warn", Time: time.Unix(20, 0), Message: "message\r\ncontinued"}
	line := formatRFC5424(settings, event)
	if !strings.Contains(line, `[wordlist@32473 category="security\]" level="warn"]`) {
		t.Fatalf("RFC 5424 structured data is missing or unescaped: %q", line)
	}
	if escaped := escapeStructuredDataValue("x]"); escaped != "x\\]" {
		t.Fatalf("structured-data closing bracket = %q, want %q", escaped, "x\\]")
	}
	if escaped := escapeStructuredDataValue(`x"`); escaped != `x\"` {
		t.Fatalf("structured-data quote = %q, want escaped quote", escaped)
	}
	if escaped := escapeStructuredDataValue(`x\`); escaped != `x\\` {
		t.Fatalf("structured-data backslash = %q, want escaped backslash", escaped)
	}
	if strings.ContainsAny(line, "\r\n") || !strings.HasSuffix(line, "message  continued") {
		t.Fatalf("RFC 5424 message was not kept on one line: %q", line)
	}
}

func TestSyslogTLSUsesVerificationAndConfinesKeyFiles(t *testing.T) {
	root := t.TempDir()
	manager := &Manager{configDir: root}
	configValue, err := manager.syslogTLSConfig(config.RemoteSyslogTLS{VerifyPeer: true}, "collector.example:6514")
	if err != nil {
		t.Fatal(err)
	}
	if configValue.MinVersion != tls.VersionTLS12 || configValue.InsecureSkipVerify || configValue.ServerName != "collector.example" {
		t.Fatalf("TLS defaults = min=%d skip_verify=%v server_name=%q", configValue.MinVersion, configValue.InsecureSkipVerify, configValue.ServerName)
	}
	if _, err := resolveSSLFile(root, "../outside.key", true); err == nil {
		t.Fatal("TLS key traversal was accepted")
	}
	keyPath := filepath.Join(root, "ssl", "client.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("invalid private key"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveSSLFile(root, "client.key", true); err == nil {
		t.Fatal("TLS client key with group/other access was accepted")
	}
}

func TestRemoteManagerCloseIsIdempotent(t *testing.T) {
	manager, err := New(config.RemoteLogsConfig{}, t.TempDir(), "wordList", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
}
