// Package email provides SMTP transport with explicit TLS policy and RFC
// compliant notification message construction.
package email

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// TLSMode controls how an SMTP connection negotiates transport encryption.
type TLSMode string

const (
	// TLSAuto uses implicit TLS on port 465 and opportunistic STARTTLS elsewhere.
	TLSAuto TLSMode = "auto"
	// TLSStartTLS requires an SMTP STARTTLS upgrade.
	TLSStartTLS TLSMode = "starttls"
	// TLSImplicit starts TLS before the SMTP greeting.
	TLSImplicit TLSMode = "tls"
	// TLSNone uses plain SMTP and never sends AUTH.
	TLSNone TLSMode = "none"
)

// Config contains one SMTP relay's connection and authentication settings.
type Config struct {
	Host        string
	Port        int
	Username    string
	Password    string
	TLS         TLSMode
	Timeout     time.Duration
	dialContext func(context.Context, string, string) (net.Conn, error)
}

// Message is one notification email addressed to a single recipient.
type Message struct {
	FromName      string
	FromEmail     string
	ReplyTo       string
	To            string
	Subject       string
	Text          string
	HTML          string
	MessageDomain string
	Attachments   []Attachment
}

// Attachment is a filename-safe MIME attachment with its original bytes.
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

type session struct {
	conn        net.Conn
	reader      *bufio.Reader
	config      Config
	secure      bool
	host        string
	contextStop func() bool
}

type smtpReply struct {
	code  int
	lines []string
}

// BuildMessage creates one RFC 5322 message with a multipart/alternative body.
func BuildMessage(message Message) ([]byte, error) {
	fromName, err := safeHeaderValue("From name", message.FromName, true)
	if err != nil {
		return nil, err
	}
	fromEmail, err := addressSpec("From email", message.FromEmail)
	if err != nil {
		return nil, err
	}
	to, err := addressSpec("recipient", message.To)
	if err != nil {
		return nil, err
	}
	subject, err := safeHeaderValue("Subject", message.Subject, false)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(subject) == "" {
		return nil, errors.New("subject must not be empty")
	}
	replyTo := ""
	if message.ReplyTo != "" {
		replyTo, err = addressSpec("Reply-To", message.ReplyTo)
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(message.Text) == "" {
		return nil, errors.New("plain-text email body must not be empty")
	}
	if !utf8.ValidString(message.Text) || !utf8.ValidString(message.HTML) {
		return nil, errors.New("email body must be valid UTF-8")
	}
	for _, attachment := range message.Attachments {
		if err := validateAttachment(attachment); err != nil {
			return nil, err
		}
	}
	if message.HTML == "" {
		message.HTML = "<pre>" + html.EscapeString(message.Text) + "</pre>"
	}
	domain := message.MessageDomain
	if strings.TrimSpace(domain) == "" || strings.EqualFold(domain, "localhost") || strings.HasSuffix(strings.ToLower(domain), ".localhost") {
		return nil, errors.New("email Message-ID domain must be a configured FQDN")
	}
	domain, err = safeHeaderValue("Message-ID domain", domain, false)
	if err != nil || strings.ContainsAny(domain, " <>@") {
		return nil, errors.New("invalid Message-ID domain")
	}
	if _, err := netip.ParseAddr(strings.Trim(domain, "[]")); err == nil || !strings.Contains(domain, ".") {
		return nil, errors.New("email Message-ID domain must be a configured FQDN")
	}
	if _, err := mail.ParseAddress("message@" + domain); err != nil {
		return nil, errors.New("invalid Message-ID domain")
	}
	boundary, err := randomHex(18)
	if err != nil {
		return nil, fmt.Errorf("generate MIME boundary: %w", err)
	}
	alternativeBoundary := boundary
	if len(message.Attachments) > 0 {
		alternativeBoundary, err = randomHex(18)
		if err != nil {
			return nil, fmt.Errorf("generate MIME alternative boundary: %w", err)
		}
	}
	messageID, err := randomHex(16)
	if err != nil {
		return nil, fmt.Errorf("generate Message-ID: %w", err)
	}
	from := (&mail.Address{Name: fromName, Address: fromEmail}).String()
	if !isASCII(fromName) {
		from = encodeHeaderText(fromName) + " <" + fromEmail + ">"
	}
	encodedSubject := encodeHeaderText(subject)
	date := time.Now().Format(time.RFC1123Z)
	var output bytes.Buffer
	for _, header := range []struct{ name, value string }{
		{"From", from}, {"To", to}, {"Subject", encodedSubject}, {"Date", date},
		{"Message-ID", "<" + messageID + "@" + domain + ">"}, {"MIME-Version", "1.0"},
		{"Auto-Submitted", "auto-generated"},
	} {
		if err := writeFoldedHeader(&output, header.name, header.value); err != nil {
			return nil, err
		}
	}
	contentType := `multipart/alternative; boundary="` + alternativeBoundary + `"`
	if len(message.Attachments) > 0 {
		contentType = `multipart/mixed; boundary="` + boundary + `"`
	}
	if err := writeFoldedHeader(&output, "Content-Type", contentType); err != nil {
		return nil, err
	}
	if replyTo != "" {
		if err := writeFoldedHeader(&output, "Reply-To", replyTo); err != nil {
			return nil, err
		}
	}
	output.WriteString("\r\n")
	if len(message.Attachments) > 0 {
		output.WriteString("--" + boundary + "\r\n")
		output.WriteString("Content-Type: multipart/alternative; boundary=\"" + alternativeBoundary + "\"\r\n\r\n")
	}
	if err := writeBodyPart(&output, alternativeBoundary, "text/plain", message.Text); err != nil {
		return nil, err
	}
	if err := writeBodyPart(&output, alternativeBoundary, "text/html", message.HTML); err != nil {
		return nil, err
	}
	output.WriteString("--" + alternativeBoundary + "--\r\n")
	for _, attachment := range message.Attachments {
		if err := writeAttachmentPart(&output, boundary, attachment); err != nil {
			return nil, err
		}
	}
	if len(message.Attachments) > 0 {
		output.WriteString("--" + boundary + "--\r\n")
	}
	return output.Bytes(), nil
}

func validateAttachment(attachment Attachment) error {
	if attachment.Filename == "" || attachment.Filename == "." || attachment.Filename == ".." || len(attachment.Data) == 0 {
		return errors.New("attachment requires a filename and non-empty data")
	}
	for _, char := range attachment.Filename {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-", char) {
			return errors.New("attachment filename contains unsupported characters")
		}
	}
	mediaType, _, err := mime.ParseMediaType(attachment.ContentType)
	if err != nil || strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		return errors.New("attachment content type is invalid")
	}
	return nil
}

func writeAttachmentPart(output *bytes.Buffer, boundary string, attachment Attachment) error {
	mediaType, _, _ := mime.ParseMediaType(attachment.ContentType)
	name := mime.FormatMediaType(mediaType, map[string]string{"name": attachment.Filename})
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": attachment.Filename})
	if name == "" || disposition == "" {
		return errors.New("attachment headers are invalid")
	}
	output.WriteString("--" + boundary + "\r\n")
	output.WriteString("Content-Type: " + name + "\r\n")
	output.WriteString("Content-Transfer-Encoding: base64\r\n")
	output.WriteString("Content-Disposition: " + disposition + "\r\n\r\n")
	encoded := base64.StdEncoding.EncodeToString(attachment.Data)
	for len(encoded) > 76 {
		output.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	output.WriteString(encoded + "\r\n")
	return nil
}

// Send sends one message to one SMTP envelope recipient.
func Send(ctx context.Context, config Config, message Message) error {
	body, err := BuildMessage(message)
	if err != nil {
		return err
	}
	s, err := openSession(ctx, config, true)
	if err != nil {
		return err
	}
	defer s.close()
	from, _ := addressSpec("From email", message.FromEmail)
	to, _ := addressSpec("recipient", message.To)
	if _, err := s.command("MAIL FROM:<"+from+">", 250); err != nil {
		return err
	}
	if _, err := s.command("RCPT TO:<"+to+">", 250, 251); err != nil {
		return err
	}
	if _, err := s.command("DATA", 354); err != nil {
		return err
	}
	if err := s.writeData(body); err != nil {
		return err
	}
	if _, err := s.readReply(250); err != nil {
		return err
	}
	_, err = s.command("QUIT", 221)
	return err
}

// TestEHLO checks relay readiness using the same TLS negotiation as Send.
func TestEHLO(ctx context.Context, config Config) error {
	s, err := openSession(ctx, config, false)
	if err != nil {
		return err
	}
	defer s.close()
	if (config.Username != "" || config.Password != "") && !s.secure {
		return errors.New("SMTP credentials are configured but TLS was not negotiated; refusing cleartext AUTH")
	}
	_, err = s.command("QUIT", 221)
	return err
}

// PrivateLiteral classifies only the configured SMTP host string, never DNS results.
func PrivateLiteral(host string) bool {
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	address = address.Unmap()
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return true
	}
	shared, _ := netip.ParsePrefix("100.64.0.0/10")
	return shared.Contains(address)
}

// TLSConfig skips certificate validation only for configured private IP literals.
func TLSConfig(host string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.Trim(host, "[]")}
	// The spec allows relaxed certificate checks only for private IP literals.
	// #nosec G402 -- restricted to configured private IP literals
	if PrivateLiteral(host) {
		config.InsecureSkipVerify = true
	}
	return config
}

// VerificationNotice returns the one-time operator notice for a private IP literal.
func VerificationNotice(host string) string {
	if !PrivateLiteral(host) {
		return ""
	}
	return fmt.Sprintf("SMTP host %s is a private address: TLS certificate verification skipped", host)
}

func openSession(ctx context.Context, config Config, authenticate bool) (*session, error) {
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	mode := config.TLS
	if mode == "" {
		mode = TLSAuto
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	port := config.Port
	if port == 0 {
		port = 587
	}
	address := net.JoinHostPort(strings.Trim(config.Host, "[]"), strconv.Itoa(port))
	conn, err := dialSMTP(ctx, config, address, timeout)
	if err != nil {
		return nil, fmt.Errorf("connect to SMTP relay: %w", err)
	}
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = conn.SetDeadline(deadline)
	s := &session{conn: conn, reader: bufio.NewReader(conn), config: config, host: strings.Trim(config.Host, "[]")}
	s.contextStop = context.AfterFunc(ctx, func() { _ = conn.Close() })
	fail := func(err error) (*session, error) { s.close(); return nil, err }
	if implicitTLS(mode, port) {
		if err := s.startTLS(); err != nil {
			return fail(err)
		}
	}
	if _, err := s.readReply(220); err != nil {
		return fail(err)
	}
	reply, err := s.command("EHLO wordlist", 250)
	if err != nil {
		return fail(err)
	}
	startTLSAvailable := replyHasCapability(reply, "STARTTLS")
	if mode == TLSStartTLS && !startTLSAvailable {
		return fail(errors.New("SMTP server does not offer required STARTTLS"))
	}
	if wantsSTARTTLS(mode, port, startTLSAvailable) && !s.secure {
		if _, err := s.command("STARTTLS", 220); err != nil {
			return fail(fmt.Errorf("SMTP STARTTLS negotiation failed: %w", err))
		}
		if err := s.startTLS(); err != nil {
			return fail(fmt.Errorf("SMTP TLS handshake failed: %w", err))
		}
		if _, err := s.command("EHLO wordlist", 250); err != nil {
			return fail(err)
		}
	}
	if mode == TLSStartTLS && !s.secure {
		return fail(errors.New("SMTP STARTTLS was required but TLS was not established"))
	}
	if mode == TLSAuto && startTLSAvailable && port != 465 && !s.secure {
		return fail(errors.New("SMTP advertised STARTTLS but TLS was not established"))
	}
	if config.Username != "" || config.Password != "" {
		if !s.secure {
			return fail(errors.New("SMTP credentials are configured but TLS was not negotiated; refusing cleartext AUTH"))
		}
		if authenticate {
			if err := s.authenticate(); err != nil {
				return fail(err)
			}
		}
	}
	return s, nil
}

func implicitTLS(mode TLSMode, port int) bool {
	return mode == TLSImplicit || (mode == TLSAuto && port == 465)
}

func wantsSTARTTLS(mode TLSMode, port int, offered bool) bool {
	return mode == TLSStartTLS || (mode == TLSAuto && port != 465 && offered)
}

func dialSMTP(ctx context.Context, config Config, address string, timeout time.Duration) (net.Conn, error) {
	if config.dialContext != nil {
		return config.dialContext(ctx, "tcp", address)
	}
	dialer := &net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", address)
}

func validateConfig(config Config) error {
	if strings.TrimSpace(config.Host) == "" {
		return errors.New("SMTP host is required")
	}
	if strings.ContainsAny(config.Host, "\r\n") {
		return errors.New("SMTP host contains an invalid line break")
	}
	if config.Port < 0 || config.Port > 65535 {
		return errors.New("SMTP port must be between 1 and 65535")
	}
	if (config.Username == "") != (config.Password == "") {
		return errors.New("SMTP username and password must be configured together")
	}
	mode := config.TLS
	if mode == "" {
		mode = TLSAuto
	}
	switch mode {
	case TLSAuto, TLSStartTLS, TLSImplicit, TLSNone:
	default:
		return fmt.Errorf("unsupported SMTP TLS mode %q", mode)
	}
	return nil
}

func (s *session) startTLS() error {
	tlsConn := tls.Client(s.conn, TLSConfig(s.host))
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	s.secure = true
	return nil
}

func (s *session) authenticate() error {
	payload := base64.StdEncoding.EncodeToString([]byte("\x00" + s.config.Username + "\x00" + s.config.Password))
	reply, err := s.command("AUTH PLAIN "+payload, 235)
	if err == nil {
		return nil
	}
	if reply.code != 334 {
		return fmt.Errorf("SMTP AUTH failed: %w", err)
	}
	if _, err := s.command(payload, 235); err != nil {
		return fmt.Errorf("SMTP AUTH failed: %w", err)
	}
	return nil
}

func (s *session) command(command string, expected ...int) (smtpReply, error) {
	if strings.ContainsAny(command, "\r\n") {
		return smtpReply{}, errors.New("invalid SMTP command")
	}
	if _, err := io.WriteString(s.conn, command+"\r\n"); err != nil {
		return smtpReply{}, fmt.Errorf("write SMTP command: %w", err)
	}
	return s.readReply(expected...)
}

func (s *session) readReply(expected ...int) (smtpReply, error) {
	reply := smtpReply{}
	finished := false
	for lineCount := 0; lineCount < 100; lineCount++ {
		line, err := s.reader.ReadString('\n')
		if err != nil {
			return reply, fmt.Errorf("read SMTP response: %w", err)
		}
		if len(line) > 8192 {
			return reply, errors.New("SMTP response line exceeds limit")
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if len(line) < 4 {
			return reply, errors.New("malformed SMTP response")
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return reply, errors.New("malformed SMTP response code")
		}
		if reply.code == 0 {
			reply.code = code
		} else if reply.code != code {
			return reply, errors.New("inconsistent SMTP multiline response")
		}
		reply.lines = append(reply.lines, line[4:])
		if line[3] == ' ' {
			finished = true
			break
		}
		if line[3] != '-' {
			return reply, errors.New("malformed SMTP response separator")
		}
	}
	if !finished {
		return reply, errors.New("SMTP response has too many lines")
	}
	for _, code := range expected {
		if reply.code == code {
			return reply, nil
		}
	}
	return reply, fmt.Errorf("unexpected SMTP response %d: %s", reply.code, strings.Join(reply.lines, "; "))
}

func (s *session) writeData(message []byte) error {
	value := strings.ReplaceAll(string(message), "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	value = strings.TrimSuffix(value, "\n")
	lines := strings.Split(value, "\n")
	var output strings.Builder
	for _, line := range lines {
		if strings.HasPrefix(line, ".") {
			output.WriteByte('.')
		}
		output.WriteString(line)
		output.WriteString("\r\n")
	}
	output.WriteString(".\r\n")
	if _, err := io.WriteString(s.conn, output.String()); err != nil {
		return fmt.Errorf("write SMTP message: %w", err)
	}
	return nil
}

func (s *session) close() {
	if s.contextStop != nil {
		s.contextStop()
	}
	_ = s.conn.Close()
}

func replyHasCapability(reply smtpReply, capability string) bool {
	for _, line := range reply.lines {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.EqualFold(fields[0], capability) {
			return true
		}
	}
	return false
}

func safeHeaderValue(label, value string, emptyOK bool) (string, error) {
	if strings.ContainsAny(value, "\r\n") {
		return "", fmt.Errorf("%s contains a line break", label)
	}
	for _, r := range value {
		if r == 0 || (unicode.IsControl(r) && r != '\t') {
			return "", fmt.Errorf("%s contains a control character", label)
		}
	}
	if !emptyOK && strings.TrimSpace(value) == "" {
		return "", fmt.Errorf("%s must not be empty", label)
	}
	return value, nil
}

func addressSpec(label, value string) (string, error) {
	value, err := safeHeaderValue(label, value, false)
	if err != nil {
		return "", err
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Name != "" || parsed.Address == "" || strings.ContainsAny(parsed.Address, "\r\n") {
		return "", fmt.Errorf("%s must be one valid email address", label)
	}
	return parsed.Address, nil
}

func encodeHeaderText(value string) string {
	if isASCII(value) {
		return value
	}
	const maxChunkBytes = 15
	chunks := make([]string, 0)
	var chunk strings.Builder
	chunkBytes := 0
	for _, r := range value {
		piece := string(r)
		if chunkBytes+len(piece) > maxChunkBytes && chunkBytes > 0 {
			chunks = append(chunks, mime.QEncoding.Encode("UTF-8", chunk.String()))
			chunk.Reset()
			chunkBytes = 0
		}
		chunk.WriteString(piece)
		chunkBytes += len(piece)
	}
	if chunkBytes > 0 {
		chunks = append(chunks, mime.QEncoding.Encode("UTF-8", chunk.String()))
	}
	return strings.Join(chunks, " ")
}

func isASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func writeFoldedHeader(output *bytes.Buffer, name, value string) error {
	if strings.ContainsAny(name, "\r\n:") || strings.ContainsAny(value, "\r\n") {
		return errors.New("invalid email header")
	}
	line := name + ": " + value
	for len(line) > 78 {
		if len(line) > 998 {
			return fmt.Errorf("email header %s exceeds RFC line limit", name)
		}
		cut := strings.LastIndex(line[:78], " ")
		if cut <= len(name)+1 {
			if len(line) <= 998 {
				output.WriteString(line + "\r\n")
				return nil
			}
			return fmt.Errorf("email header %s cannot be safely folded below RFC line limit", name)
		}
		output.WriteString(line[:cut] + "\r\n\t")
		line = strings.TrimLeft(line[cut:], " ")
	}
	if len(line) > 998 {
		return fmt.Errorf("email header %s exceeds RFC line limit", name)
	}
	output.WriteString(line + "\r\n")
	return nil
}

func writeBodyPart(output *bytes.Buffer, boundary, mediaType, body string) error {
	output.WriteString("--" + boundary + "\r\n")
	output.WriteString("Content-Type: " + mediaType + "; charset=UTF-8\r\n")
	output.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	writer := quotedprintable.NewWriter(output)
	if _, err := io.WriteString(writer, normalizeCRLF(body)); err != nil {
		_ = writer.Close()
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if !bytes.HasSuffix(output.Bytes(), []byte("\r\n")) {
		output.WriteString("\r\n")
	}
	return nil
}

func normalizeCRLF(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

func randomHex(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", data), nil
}
