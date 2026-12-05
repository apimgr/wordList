package tor

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestBackendParsesProxyProtocolCircuitIdentity(t *testing.T) {
	backend, err := startBackend(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.RemoteAddr)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("close backend: %v", err)
		}
	}()
	conn, err := net.Dial("tcp", backend.address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close connection: %v", err)
		}
	}()
	requestText := "PROXY TCP6 fd00:0000:0000:0000:0000:0000:1234:5678 fd00:0000:0000:0000:0000:0000:0000:0001 54321 80\r\nGET / HTTP/1.1\r\nHost: example.onion\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, requestText); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(body)); got != "tor:305419896" {
		t.Fatalf("backend client identity = %q", got)
	}
}
