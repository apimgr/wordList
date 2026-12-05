package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var i2pBase64 = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~")
var errNoProvider = errors.New("no I2P provider is available")
var errI2PDuplicateDestination = errors.New("I2P destination is already active")

type samReply struct {
	topic, action string
	values        map[string]string
}

func parseSAMReply(line string) samReply {
	line = strings.TrimSpace(line)
	reply := samReply{values: make(map[string]string)}
	if index := strings.Index(line, `MESSAGE="`); index >= 0 {
		reply.values["MESSAGE"] = strings.Trim(line[index+len(`MESSAGE=`):], `"`)
		line = strings.TrimSpace(line[:index])
	}
	fields := strings.Fields(line)
	if len(fields) > 0 {
		reply.topic = fields[0]
	}
	if len(fields) > 1 {
		reply.action = fields[1]
	}
	if len(fields) > 2 {
		for _, field := range fields[2:] {
			if key, value, ok := strings.Cut(field, "="); ok {
				reply.values[key] = value
			}
		}
	}
	return reply
}

func samCommand(conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (samReply, error) {
	return samCommandContext(context.Background(), conn, reader, timeout, format, args...)
}

func samCommandContext(ctx context.Context, conn net.Conn, reader *bufio.Reader, timeout time.Duration, format string, args ...any) (samReply, error) {
	if ctx == nil {
		return samReply{}, errors.New("SAM command context is required")
	}
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return samReply{}, err
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if _, err := fmt.Fprintf(conn, format+"\n", args...); err != nil {
		return samReply{}, fmt.Errorf("SAM write: %w", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return samReply{}, fmt.Errorf("SAM read: %w", err)
	}
	return parseSAMReply(line), nil
}

func samDial(ctx context.Context, address string) (net.Conn, *bufio.Reader, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	reply, err := samCommandContext(ctx, conn, reader, 10*time.Second, "HELLO VERSION MIN=3.1 MAX=3.3")
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if reply.values["RESULT"] != "OK" {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SAM HELLO failed: %s %s", reply.values["RESULT"], reply.values["MESSAGE"])
	}
	return conn, reader, nil
}

func destinationBytes(private string) ([]byte, error) {
	decoded, err := i2pBase64.DecodeString(private)
	if err != nil || len(decoded) < 387 {
		return nil, errors.New("invalid I2P destination key")
	}
	destinationLength := 387 + int(binary.BigEndian.Uint16(decoded[385:387]))
	if len(decoded) < destinationLength {
		return nil, errors.New("truncated I2P destination key")
	}
	return decoded[:destinationLength], nil
}

func addressFromPrivate(private string) (string, error) {
	destination, err := destinationBytes(private)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(destination)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:])) + ".b32.i2p", nil
}

func loadOrCreateDestination(conn net.Conn, reader *bufio.Reader, path string, signatureType int) (string, error) {
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("destination key path %s is not a regular file", path)
		}
		if err := os.Chmod(path, 0600); err != nil {
			return "", fmt.Errorf("secure destination key file %s: %w", path, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	privateBytes, err := os.ReadFile(path)
	if err == nil {
		private := strings.TrimSpace(string(privateBytes))
		if _, err := destinationBytes(private); err != nil {
			return "", fmt.Errorf("corrupt destination key file %s: %w", path, err)
		}
		return private, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	reply, err := samCommand(conn, reader, 10*time.Second, "DEST GENERATE SIGNATURE_TYPE=%d", signatureType)
	if err != nil {
		return "", err
	}
	private := reply.values["PRIV"]
	if _, err := destinationBytes(private); err != nil {
		return "", errors.New("SAM returned an unusable destination key")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".site-keys-*.tmp")
	if err != nil {
		return "", err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if _, err := tmp.WriteString(private); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return "", syncErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	return private, nil
}

func createSAMSession(ctx context.Context, cfg Config, address, keyPath string, backendPort int, service *Service) error {
	control, reader, err := samDial(ctx, address)
	if err != nil {
		return fmt.Errorf("connect to I2P SAM bridge: %w", err)
	}
	stopCancellation := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stopCancellation()
	key, err := loadOrCreateDestination(control, reader, keyPath, cfg.SignatureType)
	if err != nil {
		_ = control.Close()
		return err
	}
	addressValue, err := addressFromPrivate(key)
	if err != nil {
		_ = control.Close()
		return err
	}
	if err := writeHostnameFile(keyPath, addressValue); err != nil {
		_ = control.Close()
		return fmt.Errorf("write I2P hostname: %w", err)
	}
	service.Address = addressValue
	service.control = control
	service.sessionLost = make(chan error, 1)
	id := fmt.Sprintf("site-%d", os.Getpid())
	command := "SESSION CREATE STYLE=STREAM ID=%s DESTINATION=%s i2cp.leaseSetEncType=4 inbound.length=%d outbound.length=%d inbound.quantity=%d outbound.quantity=%d"
	if service.onBuilding != nil {
		service.onBuilding()
	}
	reply, err := samCommand(control, reader, cfg.BootstrapTimeout, command, id, key, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
	if err != nil {
		return fmt.Errorf("SESSION CREATE failed: %w", err)
	}
	if reply.values["RESULT"] == "DUPLICATED_ID" {
		id += "-retry"
		reply, err = samCommand(control, reader, cfg.BootstrapTimeout, command, id, key, cfg.InboundLength, cfg.OutboundLength, cfg.InboundQuantity, cfg.OutboundQuantity)
		if err != nil {
			return fmt.Errorf("SESSION CREATE retry failed: %w", err)
		}
	}
	if reply.values["RESULT"] == "DUPLICATED_DEST" {
		return fmt.Errorf("%w; another session may still own the persisted destination", errI2PDuplicateDestination)
	}
	if reply.values["RESULT"] != "OK" {
		return fmt.Errorf("SESSION CREATE failed: %s %s", reply.values["RESULT"], reply.values["MESSAGE"])
	}
	forward, forwardReader, err := samDial(ctx, address)
	if err != nil {
		return fmt.Errorf("connect I2P forward socket: %w", err)
	}
	forwardReply, err := samCommand(forward, forwardReader, 10*time.Second, "STREAM FORWARD ID=%s PORT=%d HOST=127.0.0.1 SILENT=true", id, backendPort)
	if err != nil || forwardReply.values["RESULT"] != "OK" {
		_ = forward.Close()
		if err != nil {
			return fmt.Errorf("STREAM FORWARD failed: %w", err)
		}
		return fmt.Errorf("STREAM FORWARD failed: %s %s", forwardReply.values["RESULT"], forwardReply.values["MESSAGE"])
	}
	service.forward = forward
	go watchSessionControl(control, reader, service.sessionLost)
	return nil
}

func writeHostnameFile(keyPath, address string) error {
	if len(address) != 60 || !strings.HasSuffix(address, ".b32.i2p") {
		return errors.New("invalid I2P hostname")
	}
	directory := filepath.Dir(keyPath)
	temporary, err := os.CreateTemp(directory, ".hostname-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0644); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.WriteString(address + "\n"); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, filepath.Join(directory, "hostname")); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func watchSessionControl(conn net.Conn, reader *bufio.Reader, lost chan<- error) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		_, err := reader.ReadString('\n')
		if err == nil {
			continue
		}
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			continue
		}
		if err == io.EOF {
			err = errors.New("I2P SAM session control socket closed")
		}
		select {
		case lost <- err:
		default:
		}
		return
	}
}
