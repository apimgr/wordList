package email

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestBuildMessageHeadersAndAlternativeBodies(t *testing.T) {
	message := Message{FromName: "Jörg Example", FromEmail: "no-reply@example.test", To: "person@example.test", Subject: "Résumé update", Text: "Plain text body", HTML: "<p>HTML body</p>", MessageDomain: "example.test"}
	data, err := BuildMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(data, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("line has %d octets", len(line))
		}
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	from, err := mail.ParseAddress(parsed.Header.Get("From"))
	if err != nil {
		t.Fatal(err)
	}
	if from.Name != message.FromName {
		t.Fatalf("From name = %q", from.Name)
	}
	if parsed.Header.Get("To") != message.To {
		t.Fatalf("To = %q", parsed.Header.Get("To"))
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	if subject != message.Subject {
		t.Fatalf("Subject = %q", subject)
	}
	if parsed.Header.Get("Auto-Submitted") != "auto-generated" || parsed.Header.Get("MIME-Version") != "1.0" {
		t.Fatal("required notification headers are missing")
	}
	if _, err := mail.ParseDate(parsed.Header.Get("Date")); err != nil {
		t.Fatalf("invalid Date: %v", err)
	}
	if !strings.Contains(parsed.Header.Get("Message-ID"), "@example.test>") {
		t.Fatalf("unexpected Message-ID %q", parsed.Header.Get("Message-ID"))
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("Content-Type = %q, %v", mediaType, err)
	}
	mr := multipart.NewReader(parsed.Body, params["boundary"])
	plain, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if got := plain.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/plain;") {
		t.Fatalf("first part is %q", got)
	}
	plainBody, err := io.ReadAll(plain)
	if err != nil || strings.TrimSpace(string(plainBody)) == "" {
		t.Fatalf("plain body is empty: %v", err)
	}
	htmlPart, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if got := htmlPart.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/html;") {
		t.Fatalf("second part is %q", got)
	}
	htmlBody, err := io.ReadAll(htmlPart)
	if err != nil || !strings.Contains(string(htmlBody), "HTML body") {
		t.Fatalf("HTML body missing: %v", err)
	}
}

func TestBuildMessageRejectsHeaderInjection(t *testing.T) {
	base := Message{FromName: "WordList", FromEmail: "no-reply@example.test", To: "person@example.test", Subject: "Notice", Text: "Body", MessageDomain: "example.test"}
	for name, mutate := range map[string]func(*Message){
		"recipient":    func(message *Message) { message.To = "person@example.test\r\nBcc: victim@example.test" },
		"subject":      func(message *Message) { message.Subject = "Notice\nBcc: victim@example.test" },
		"display name": func(message *Message) { message.FromName = "WordList\r\nBcc: victim@example.test" },
		"reply-to":     func(message *Message) { message.ReplyTo = "person@example.test\r\nBcc: victim@example.test" },
	} {
		t.Run(name, func(t *testing.T) {
			message := base
			mutate(&message)
			if _, err := BuildMessage(message); err == nil {
				t.Fatal("header injection was accepted")
			}
		})
	}
}

func TestBuildMessageRequiresConfiguredFQDN(t *testing.T) {
	base := Message{FromName: "WordList", FromEmail: "no-reply@example.test", To: "person@example.test", Subject: "Notice", Text: "Body"}
	for _, domain := range []string{"", "localhost", "mail.localhost", "127.0.0.1", "::1"} {
		t.Run(domain, func(t *testing.T) {
			message := base
			message.MessageDomain = domain
			if _, err := BuildMessage(message); err == nil || !strings.Contains(err.Error(), "configured FQDN") {
				t.Fatalf("BuildMessage() error = %v, want configured-FQDN error", err)
			}
		})
	}
}

func TestBuildMessageEncodesAttachmentsInMultipartMixed(t *testing.T) {
	payload := []byte("encrypted report payload")
	message := Message{
		FromName: "WordList", FromEmail: "no-reply@example.test", To: "security@example.test",
		Subject: "Encrypted security report", Text: "Warning: the project PGP key is not configured.",
		MessageDomain: "example.test", Attachments: []Attachment{{Filename: "sec_0123456789abcdef.encrypted", ContentType: "application/octet-stream", Data: payload}},
	}
	data, err := BuildMessage(message)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := mail.ReadMessage(bufio.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("Content-Type = %q, %v", parsed.Header.Get("Content-Type"), err)
	}
	reader := multipart.NewReader(parsed.Body, params["boundary"])
	alternative, err := reader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	altType, altParams, err := mime.ParseMediaType(alternative.Header.Get("Content-Type"))
	if err != nil || altType != "multipart/alternative" {
		t.Fatalf("first mixed part type = %q, %v", alternative.Header.Get("Content-Type"), err)
	}
	altReader := multipart.NewReader(alternative, altParams["boundary"])
	plain, err := altReader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(plain)
	if err != nil || !strings.Contains(string(body), "PGP key is not configured") {
		t.Fatalf("warning body = %q, %v", body, err)
	}
	attachment, err := reader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	disposition, params, err := mime.ParseMediaType(attachment.Header.Get("Content-Disposition"))
	if err != nil || disposition != "attachment" || params["filename"] != message.Attachments[0].Filename {
		t.Fatalf("Content-Disposition = %q, %v", attachment.Header.Get("Content-Disposition"), err)
	}
	encoded, err := io.ReadAll(attachment)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded attachment = %q, %v", decoded, err)
	}
}

func TestPrivateLiteralCertificatePolicy(t *testing.T) {
	tests := []struct {
		host    string
		private bool
	}{
		{"10.2.3.4", true}, {"172.16.0.1", true}, {"172.31.255.254", true},
		{"192.168.1.2", true}, {"100.64.0.1", true}, {"100.127.255.254", true},
		{"127.0.0.1", true}, {"169.254.1.2", true}, {"::1", true},
		{"fc00::1", true}, {"fe80::1", true}, {"8.8.8.8", false},
		{"2001:4860:4860::8888", false}, {"smtp.example.test", false}, {"localhost", false},
	}
	for _, test := range tests {
		t.Run(test.host, func(t *testing.T) {
			if got := PrivateLiteral(test.host); got != test.private {
				t.Fatalf("PrivateLiteral = %t", got)
			}
			if TLSConfig(test.host).InsecureSkipVerify != test.private {
				t.Fatal("certificate verification policy does not match literal classification")
			}
		})
	}
}

func TestSMTPDetectionCandidatesPreservePriorityAndDeduplicate(t *testing.T) {
	hosts := SMTPDetectionHosts("example.test")
	if len(hosts) < 4 || hosts[0] != "127.0.0.1" || hosts[1] != "172.17.0.1" {
		t.Fatalf("detection host order = %v", hosts)
	}
	seen := make(map[string]bool)
	for _, host := range hosts {
		if seen[host] {
			t.Fatalf("duplicate SMTP host candidate %q in %v", host, hosts)
		}
		seen[host] = true
	}
	if !seen["example.test"] || !seen["mail.example.test"] || !seen["smtp.example.test"] {
		t.Fatalf("FQDN candidates missing: %v", hosts)
	}
}

func TestDefaultGatewayParsers(t *testing.T) {
	t.Run("Linux route table", func(t *testing.T) {
		output := "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
			"eth0 00000000 0101A8C0 0003 0 0 100 00000000 0 0 0\n"
		if got := parseLinuxDefaultGateway(output); got != "192.168.1.1" {
			t.Fatalf("Linux default gateway = %q", got)
		}
		output = strings.Replace(output, "0003", "0002", 1)
		if got := parseLinuxDefaultGateway(output); got != "" {
			t.Fatalf("down Linux route gateway = %q, want empty", got)
		}
	})

	t.Run("BSD route output", func(t *testing.T) {
		output := "route to: default\ndestination: default\nmask: default\ngateway: 192.168.1.1\ninterface: en0\n"
		if got := parseRouteDefaultGateway(output); got != "192.168.1.1" {
			t.Fatalf("BSD default gateway = %q", got)
		}
		if got := parseRouteDefaultGateway("gateway: not-an-ip\n"); got != "" {
			t.Fatalf("invalid BSD gateway = %q, want empty", got)
		}
	})

	t.Run("Windows route table", func(t *testing.T) {
		output := "Network Destination Netmask Gateway Interface Metric\n" +
			"0.0.0.0 0.0.0.0 192.168.1.1 192.168.1.25 25\n"
		if got := parseWindowsDefaultGateway(output); got != "192.168.1.1" {
			t.Fatalf("Windows default gateway = %q", got)
		}
		if got := parseWindowsDefaultGateway("0.0.0.0 255.0.0.0 192.168.1.1 192.168.1.25 25\n"); got != "" {
			t.Fatalf("non-default Windows gateway = %q, want empty", got)
		}
	})
}

func TestSMTPAutoTLSAndAuthOrdering(t *testing.T) {
	for _, port := range []int{25, 587} {
		t.Run(fmt.Sprint("port-", port), func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			commands := make(chan string, 3)
			go serveNoStartTLS(serverConn, commands)
			config := Config{Host: "127.0.0.1", Port: port, Username: "user", Password: "secret", TLS: TLSAuto, dialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
			if _, err := openSession(context.Background(), config, true); err == nil {
				t.Fatal("credentials were accepted without TLS")
			}
			closeConn(serverConn)
			for command := range commands {
				if strings.HasPrefix(strings.ToUpper(command), "AUTH ") {
					t.Fatal("AUTH was sent before TLS")
				}
			}
		})
	}
}

func TestAutoSTARTTLSAuthenticatesAfterUpgrade(t *testing.T) {
	certificate := testCertificate(t)
	for _, port := range []int{25, 587} {
		t.Run(fmt.Sprint("port-", port), func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			commands := make(chan string, 8)
			done := make(chan error, 1)
			go serveSTARTTLS(serverConn, certificate, commands, done)
			config := Config{Host: "127.0.0.1", Port: port, Username: "user", Password: "secret", TLS: TLSAuto, Timeout: time.Second * 3, dialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
			message := Message{FromName: "WordList", FromEmail: "no-reply@example.test", To: "person@example.test", Subject: "Test", Text: "Body", MessageDomain: "example.test"}
			if err := Send(context.Background(), config, message); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var received []string
			for command := range commands {
				received = append(received, command)
			}
			startTLS, auth, secondEHLO := -1, -1, -1
			for index, command := range received {
				upper := strings.ToUpper(command)
				if upper == "STARTTLS" {
					startTLS = index
				}
				if strings.HasPrefix(upper, "AUTH PLAIN") {
					auth = index
				}
				if upper == "EHLO WORDLIST" && startTLS >= 0 && secondEHLO < 0 {
					secondEHLO = index
				}
			}
			if startTLS < 0 || secondEHLO <= startTLS || auth <= secondEHLO {
				t.Fatalf("commands were not TLS-safe: %v", received)
			}
		})
	}
}

func TestSTARTTLSModeFailsWithoutCapability(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	commands := make(chan string, 3)
	go serveNoStartTLS(serverConn, commands)
	config := Config{Host: "127.0.0.1", Port: 587, TLS: TLSStartTLS, dialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
	if _, err := openSession(context.Background(), config, false); err == nil {
		t.Fatal("STARTTLS silently fell back to plaintext")
	}
	closeConn(serverConn)
	for command := range commands {
		if strings.EqualFold(command, "STARTTLS") {
			t.Fatal("STARTTLS sent without capability")
		}
	}
}

func TestEHLOReadinessDoesNotAuthenticate(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	commands := make(chan string, 3)
	go serveNoStartTLS(serverConn, commands)
	config := Config{Host: "smtp.example.test", Port: 587, Username: "user", Password: "secret", TLS: TLSNone, dialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
	if err := TestEHLO(context.Background(), config); err == nil {
		t.Fatal("credentials without TLS should fail readiness")
	}
	closeConn(serverConn)
	for command := range commands {
		if strings.HasPrefix(strings.ToUpper(command), "AUTH ") {
			t.Fatal("EHLO test sent AUTH")
		}
	}
}

func TestEHLOReadinessSucceedsOnAvailablePlainRelay(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	commands := make(chan string, 3)
	go serveNoStartTLS(serverConn, commands)
	config := Config{Host: "smtp.example.test", Port: 587, TLS: TLSAuto, dialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
	if err := TestEHLO(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	closeConn(serverConn)
	for command := range commands {
		if strings.HasPrefix(strings.ToUpper(command), "AUTH ") {
			t.Fatal("EHLO test sent AUTH")
		}
	}
}

func TestAutoImplicitTLSPortSelection(t *testing.T) {
	for _, test := range []struct {
		port     int
		implicit bool
	}{{25, false}, {587, false}, {465, true}} {
		if got := implicitTLS(TLSAuto, test.port); got != test.implicit {
			t.Errorf("implicitTLS(auto, %d) = %t", test.port, got)
		}
	}
	if !implicitTLS(TLSImplicit, 25) {
		t.Error("explicit tls mode was not implicit on a non-465 port")
	}
}

func TestAutoUsesImplicitTLSOnPort465(t *testing.T) {
	certificate := testCertificate(t)
	clientConn, serverConn := net.Pipe()
	commands := make(chan string, 2)
	done := make(chan error, 1)
	go func() {
		defer func() {
			if err := serverConn.Close(); err != nil {
				t.Errorf("close test relay: %v", err)
			}
		}()
		tlsConn := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		if err := tlsConn.Handshake(); err != nil {
			done <- err
			close(commands)
			return
		}
		reader := bufio.NewReader(tlsConn)
		if _, err := io.WriteString(tlsConn, "220 test relay\r\n"); err != nil {
			done <- err
			close(commands)
			return
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			done <- err
			close(commands)
			return
		}
		commands <- strings.TrimSpace(line)
		if _, err := io.WriteString(tlsConn, "250 test relay\r\n"); err != nil {
			done <- err
			close(commands)
			return
		}
		line, err = reader.ReadString('\n')
		if err != nil {
			done <- err
			close(commands)
			return
		}
		commands <- strings.TrimSpace(line)
		_, err = io.WriteString(tlsConn, "221 bye\r\n")
		done <- err
		close(commands)
	}()
	config := Config{Host: "127.0.0.1", Port: 465, TLS: TLSAuto, Timeout: 3 * time.Second, dialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
	if err := TestEHLO(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	seen := make([]string, 0, 2)
	for command := range commands {
		seen = append(seen, command)
	}
	if len(seen) != 2 || seen[0] != "EHLO wordlist" || seen[1] != "QUIT" {
		t.Fatalf("unexpected implicit-TLS SMTP commands: %v", seen)
	}
}

func serveNoStartTLS(conn net.Conn, commands chan<- string) {
	defer close(commands)
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	_, _ = io.WriteString(conn, "220 test relay\r\n")
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	commands <- strings.TrimSpace(line)
	_, _ = io.WriteString(conn, "250-test relay\r\n250 AUTH PLAIN\r\n")
	for {
		line, err = reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		commands <- command
		if strings.EqualFold(command, "QUIT") {
			_, _ = io.WriteString(conn, "221 bye\r\n")
			return
		}
	}
}

func serveSTARTTLS(conn net.Conn, certificate tls.Certificate, commands chan<- string, done chan<- error) {
	defer close(commands)
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	write := func(value string) error { _, err := io.WriteString(conn, value); return err }
	readCommand := func() (string, error) {
		line, err := reader.ReadString('\n')
		if err == nil {
			commands <- strings.TrimSpace(line)
		}
		return strings.TrimSpace(line), err
	}
	if err := write("220 test relay\r\n"); err != nil {
		done <- err
		return
	}
	if _, err := readCommand(); err != nil {
		done <- err
		return
	}
	if err := write("250-test relay\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"); err != nil {
		done <- err
		return
	}
	if _, err := readCommand(); err != nil {
		done <- err
		return
	}
	if err := write("220 begin TLS\r\n"); err != nil {
		done <- err
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err != nil {
		done <- err
		return
	}
	reader = bufio.NewReader(tlsConn)
	line, err := reader.ReadString('\n')
	if err != nil {
		done <- err
		return
	}
	commands <- strings.TrimSpace(line)
	if err := writeTLS(tlsConn, "250 test relay\r\n"); err != nil {
		done <- err
		return
	}
	line, err = reader.ReadString('\n')
	if err != nil {
		done <- err
		return
	}
	commands <- strings.TrimSpace(line)
	if !strings.HasPrefix(strings.ToUpper(line), "AUTH PLAIN ") {
		done <- fmt.Errorf("expected AUTH after TLS, got %q", strings.TrimSpace(line))
		return
	}
	if err := writeTLS(tlsConn, "235 authenticated\r\n"); err != nil {
		done <- err
		return
	}
	for _, response := range []string{"250 sender ok\r\n", "250 recipient ok\r\n", "354 send data\r\n"} {
		line, err = reader.ReadString('\n')
		if err != nil {
			done <- err
			return
		}
		commands <- strings.TrimSpace(line)
		if strings.HasPrefix(response, "354") {
			if err := writeTLS(tlsConn, response); err != nil {
				done <- err
				return
			}
			for {
				line, err = reader.ReadString('\n')
				if err != nil {
					done <- err
					return
				}
				if strings.TrimRight(line, "\r\n") == "." {
					break
				}
			}
			if err := writeTLS(tlsConn, "250 queued\r\n"); err != nil {
				done <- err
				return
			}
			break
		}
		if err := writeTLS(tlsConn, response); err != nil {
			done <- err
			return
		}
	}
	line, err = reader.ReadString('\n')
	if err != nil {
		done <- err
		return
	}
	commands <- strings.TrimSpace(line)
	done <- writeTLS(tlsConn, "221 bye\r\n")
}

func writeTLS(conn *tls.Conn, value string) error {
	_, err := io.WriteString(conn, value)
	return err
}

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtp-test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func closeConn(conn net.Conn) { _ = conn.Close() }
