package email

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagerLogsSingleDeliveryResult(t *testing.T) {
	for _, test := range []struct {
		name       string
		failAt     string
		wantResult string
	}{
		{name: "success", wantResult: "email.delivery result=success"},
		{name: "failure", failAt: "RCPT TO", wantResult: "email.delivery result=failure"},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkClient, checkServer := net.Pipe()
			deliveryClient, deliveryServer := net.Pipe()
			var dials atomic.Int32
			config := Config{
				Host: "smtp.example.test", Port: 25, TLS: TLSNone, Timeout: time.Second,
				dialContext: func(context.Context, string, string) (net.Conn, error) {
					switch dials.Add(1) {
					case 1:
						return checkClient, nil
					case 2:
						return deliveryClient, nil
					default:
						return nil, errors.New("unexpected SMTP retry")
					}
				},
			}
			manager := NewManager(config)
			go serveManagerCheckRelay(checkServer)
			if err := manager.Check(context.Background()); err != nil {
				t.Fatalf("Check() error = %v", err)
			}

			logOutput := new(bytes.Buffer)
			previousOutput := log.Writer()
			log.SetOutput(logOutput)
			t.Cleanup(func() { log.SetOutput(previousOutput) })

			deliveryDone := make(chan error, 1)
			go func() { deliveryDone <- serveManagerDeliveryRelay(deliveryServer, test.failAt) }()
			message := Message{
				FromName: "WordList", FromEmail: "no-reply@example.test", To: "admin@example.test",
				Subject: "Scheduler event", Text: "A scheduled task failed.", MessageDomain: "example.test",
			}
			err := manager.Send(context.Background(), message)
			if test.failAt == "" && err != nil {
				t.Fatalf("Send() error = %v", err)
			}
			if test.failAt != "" && err == nil {
				t.Fatal("Send() succeeded after the relay rejected the recipient")
			}
			if relayErr := <-deliveryDone; relayErr != nil {
				t.Fatalf("relay error = %v", relayErr)
			}
			if got := dials.Load(); got != 2 {
				t.Fatalf("SMTP connection attempts = %d, want one check and one delivery", got)
			}
			if got := logOutput.String(); strings.Count(got, test.wantResult) != 1 {
				t.Fatalf("delivery log = %q, want exactly one %q", got, test.wantResult)
			}
			if strings.Contains(logOutput.String(), "admin@example.test") || strings.Contains(logOutput.String(), "Scheduler event") {
				t.Fatalf("delivery log exposed message data: %q", logOutput.String())
			}
		})
	}
}

func serveManagerCheckRelay(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	_, _ = io.WriteString(conn, "220 relay ready\r\n")
	if _, err := reader.ReadString('\n'); err != nil {
		return
	}
	_, _ = io.WriteString(conn, "250 relay ready\r\n")
	if _, err := reader.ReadString('\n'); err != nil {
		return
	}
	_, _ = io.WriteString(conn, "221 bye\r\n")
}

func serveManagerDeliveryRelay(conn net.Conn, failAt string) error {
	defer func() { _ = conn.Close() }()
	reader := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "220 relay ready\r\n"); err != nil {
		return err
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}
		command := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(strings.ToUpper(command), "EHLO "):
			_, err = io.WriteString(conn, "250 relay ready\r\n")
		case strings.HasPrefix(strings.ToUpper(command), failAt) && failAt != "":
			_, err = io.WriteString(conn, "550 recipient rejected\r\n")
			return err
		case strings.HasPrefix(strings.ToUpper(command), "MAIL FROM:"):
			_, err = io.WriteString(conn, "250 sender accepted\r\n")
		case strings.HasPrefix(strings.ToUpper(command), "RCPT TO:"):
			_, err = io.WriteString(conn, "250 recipient accepted\r\n")
		case strings.EqualFold(command, "DATA"):
			_, err = io.WriteString(conn, "354 continue\r\n")
			if err != nil {
				return err
			}
			for {
				line, err = reader.ReadString('\n')
				if err != nil {
					return err
				}
				if line == ".\r\n" {
					break
				}
			}
			_, err = io.WriteString(conn, "250 message accepted\r\n")
		case strings.EqualFold(command, "QUIT"):
			_, err = io.WriteString(conn, "221 bye\r\n")
			return err
		default:
			return errors.New("unexpected SMTP command")
		}
		if err != nil {
			return err
		}
	}
}
