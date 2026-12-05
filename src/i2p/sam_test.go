package i2p

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestI2PBase64UsesSAMAlphabet(t *testing.T) {
	encoded := i2pBase64.EncodeToString([]byte{0xfb, 0xff})
	if encoded != "-~8=" {
		t.Fatalf("I2P base64 = %q, want -~8=", encoded)
	}
	decoded, err := i2pBase64.DecodeString(encoded)
	if err != nil || len(decoded) != 2 || decoded[0] != 0xfb || decoded[1] != 0xff {
		t.Fatalf("I2P base64 round trip failed: %x, %v", decoded, err)
	}
}

func TestCreateSAMSessionPersistsDestinationAndForwardsSilently(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	private := i2pBase64.EncodeToString(destination)
	commands := make(chan string, 3)
	serverErr := make(chan error, 1)
	go func() {
		for connection := 0; connection < 2; connection++ {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErr <- acceptErr
				return
			}
			go func(conn net.Conn, isForward bool) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				if _, readErr := reader.ReadString('\n'); readErr != nil {
					serverErr <- readErr
					return
				}
				if _, writeErr := fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3"); writeErr != nil {
					serverErr <- writeErr
					return
				}
				command, readErr := reader.ReadString('\n')
				if readErr != nil {
					serverErr <- readErr
					return
				}
				commands <- strings.TrimSpace(command)
				var writeErr error
				if isForward {
					_, writeErr = fmt.Fprintln(conn, "STREAM STATUS RESULT=OK")
				} else {
					_, writeErr = fmt.Fprintf(conn, "DEST REPLY PUB=ignored PRIV=%s\n", private)
					if writeErr == nil {
						command, readErr = reader.ReadString('\n')
						if readErr == nil {
							commands <- strings.TrimSpace(command)
							_, writeErr = fmt.Fprintln(conn, "SESSION STATUS RESULT=OK")
						}
					}
				}
				if writeErr != nil {
					serverErr <- writeErr
				}
			}(conn, connection == 1)
		}
	}()
	building := false
	service := &Service{closed: make(chan struct{}), onBuilding: func() { building = true }}
	keyPath := filepath.Join(t.TempDir(), "i2p", "site", "site-keys.dat")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := createSAMSession(ctx, Config{SignatureType: 7, BootstrapTimeout: 30 * time.Second}, listener.Addr().String(), keyPath, 43210, service); err != nil {
		t.Fatal(err)
	}
	if service.Address == "" || service.control == nil || service.forward == nil {
		t.Fatalf("SAM service is incomplete: %+v", service)
	}
	if !building {
		t.Fatal("SAM tunnel build did not report the building state")
	}
	hostnamePath := filepath.Join(filepath.Dir(keyPath), "hostname")
	hostname, err := os.ReadFile(hostnamePath)
	if err != nil || strings.TrimSpace(string(hostname)) != service.Address {
		t.Fatalf("public hostname = %q, want %q: %v", hostname, service.Address, err)
	}
	if strings.Contains(string(hostname), private) {
		t.Fatal("public hostname file contains private destination material")
	}
	hostnameInfo, err := os.Stat(hostnamePath)
	if err != nil || hostnameInfo.Mode().Perm() != 0644 {
		t.Fatalf("hostname permissions=%v err=%v", hostnameInfo, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("destination key permissions=%v err=%v", info, err)
	}
	if saved, err := os.ReadFile(keyPath); err != nil || string(saved) != private {
		t.Fatalf("saved destination=%q err=%v", saved, err)
	}
	seen := make([]string, 0, 3)
	for len(seen) < 3 {
		select {
		case command := <-commands:
			seen = append(seen, command)
		case serverErr := <-serverErr:
			t.Fatal(serverErr)
		case <-ctx.Done():
			t.Fatalf("SAM commands were not all sent: %#v", seen)
		}
	}
	var hasDestination, hasSession, hasForward bool
	for _, command := range seen {
		switch {
		case strings.HasPrefix(command, "DEST GENERATE SIGNATURE_TYPE=7"):
			hasDestination = true
		case strings.HasPrefix(command, "SESSION CREATE STYLE=STREAM ID="):
			hasSession = true
		case strings.Contains(command, "STREAM FORWARD"):
			hasForward = strings.Contains(command, "SILENT=true") && strings.Contains(command, "PORT=43210")
		}
	}
	if !hasDestination || !hasSession || !hasForward {
		t.Fatalf("SAM commands missing expected operation: %#v", seen)
	}
	_ = service.Close()
}

func TestCreateSAMSessionClassifiesDuplicateDestination(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	private := i2pBase64.EncodeToString(destination)
	keyPath := filepath.Join(t.TempDir(), "site", "site-keys.dat")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(private), 0600); err != nil {
		t.Fatal(err)
	}
	serverErr := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = conn.Close() }()
		reader := bufio.NewReader(conn)
		if _, readErr := reader.ReadString('\n'); readErr != nil {
			serverErr <- readErr
			return
		}
		if _, writeErr := fmt.Fprintln(conn, "HELLO REPLY RESULT=OK VERSION=3.3"); writeErr != nil {
			serverErr <- writeErr
			return
		}
		if _, readErr := reader.ReadString('\n'); readErr != nil {
			serverErr <- readErr
			return
		}
		_, writeErr := fmt.Fprintln(conn, "SESSION STATUS RESULT=DUPLICATED_DEST")
		serverErr <- writeErr
	}()
	service := &Service{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = createSAMSession(ctx, Config{SignatureType: 7, BootstrapTimeout: 30 * time.Second}, listener.Addr().String(), keyPath, 43210, service)
	_ = service.Close()
	if !errors.Is(err, errI2PDuplicateDestination) {
		t.Fatalf("duplicate destination error = %v", err)
	}
	if serverErr := <-serverErr; serverErr != nil {
		t.Fatal(serverErr)
	}
}

func TestDefaultConfigTracksContainerActivation(t *testing.T) {
	if DefaultConfig(true).Enabled != true || DefaultConfig(false).Enabled != false {
		t.Fatal("I2P activation defaults do not follow container detection")
	}
}

func TestLoadDestinationReusesPrivateKeyAndProtectsPermissions(t *testing.T) {
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	private := i2pBase64.EncodeToString(destination)
	path := filepath.Join(t.TempDir(), "site-keys.dat")
	if err := os.WriteFile(path, []byte(private), 0644); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadOrCreateDestination(nil, nil, path, 7)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != private {
		t.Fatal("stored destination key changed")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("destination key permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestLoadDestinationRejectsCorruptKeyWithoutRegenerating(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site-keys.dat")
	if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateDestination(nil, nil, path, 7); err == nil {
		t.Fatal("corrupt destination key was accepted")
	}
}

func TestParseSAMReply(t *testing.T) {
	reply := parseSAMReply(`SESSION STATUS RESULT=INVALID_KEY MESSAGE="destination rejected"`)
	if reply.topic != "SESSION" || reply.action != "STATUS" || reply.values["RESULT"] != "INVALID_KEY" || reply.values["MESSAGE"] != "destination rejected" {
		t.Fatalf("parsed SAM reply = %#v", reply)
	}
	if reply := parseSAMReply(" \n"); reply.topic != "" || reply.action != "" || len(reply.values) != 0 {
		t.Fatalf("empty SAM reply = %#v", reply)
	}
}

func TestSAMCommandAndDialFailurePaths(t *testing.T) {
	client, peer := net.Pipe()
	_ = peer.Close()
	if _, err := samCommand(client, bufio.NewReader(client), time.Second, "SESSION STATUS"); err == nil {
		t.Fatal("SAM command succeeded after peer close")
	}
	_ = client.Close()
	if _, _, err := samDial(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("SAM dial succeeded without a listener")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close SAM test listener: %v", err)
		}
	})
	serverDone := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverDone <- acceptErr
			return
		}
		defer func() { serverDone <- connection.Close() }()
		reader := bufio.NewReader(connection)
		_, _ = reader.ReadString('\n')
		_, _ = fmt.Fprintln(connection, `HELLO REPLY RESULT=INVALID MESSAGE="unsupported version"`)
	}()
	if _, _, err := samDial(context.Background(), listener.Addr().String()); err == nil || !strings.Contains(err.Error(), "HELLO failed") {
		t.Fatalf("rejected SAM handshake error = %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Errorf("close SAM test connection: %v", err)
	}
}

func TestDestinationBytesRejectsInvalidAndTruncatedKeys(t *testing.T) {
	for _, value := range []string{"!invalid", i2pBase64.EncodeToString([]byte("short"))} {
		if _, err := destinationBytes(value); err == nil {
			t.Errorf("destinationBytes(%q) succeeded", value)
		}
	}
	truncated := make([]byte, 387)
	binary.BigEndian.PutUint16(truncated[385:387], 1)
	if _, err := destinationBytes(i2pBase64.EncodeToString(truncated)); err == nil {
		t.Fatal("truncated destination key succeeded")
	}
	if _, err := loadOrCreateDestination(nil, nil, t.TempDir(), 7); err == nil {
		t.Fatal("destination key path accepted a directory")
	}
}

func TestAddressFromPrivateDestination(t *testing.T) {
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	private := i2pBase64.EncodeToString(destination)
	got, err := addressFromPrivate(private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(destination)
	want := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest[:])) + ".b32.i2p"
	if got != want || len(strings.TrimSuffix(got, ".b32.i2p")) != 52 {
		t.Fatalf("derived address = %q, want %q", got, want)
	}
}

func TestI2PDConfigDisablesUnusedServices(t *testing.T) {
	config := i2pdConfig(12345, "/var/log/wordList/i2pd.log", "/usr/share/i2pd/certificates")
	for _, expected := range []string{"notransit = true", "floodfill = false", "port = 12345", "certsdir = /usr/share/i2pd/certificates", "[http]\nenabled = false", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false", "[sam]\nenabled = true", "[bob]\nenabled = false", "[i2cp]\nenabled = false", "[upnp]\nenabled = false"} {
		if !strings.Contains(config, expected) {
			t.Errorf("i2pd config missing %q", expected)
		}
	}
}

func TestFindReseedCertificatesUsesFirstPackagedDirectory(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "first")
	second := filepath.Join(root, "second")
	if err := os.Mkdir(first, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(second, 0700); err != nil {
		t.Fatal(err)
	}
	got, err := findReseedCertificates([]string{filepath.Join(root, "missing"), first, second})
	if err != nil || got != first {
		t.Fatalf("reseed certificate directory = %q, %v; want %q", got, err, first)
	}
	if _, err := findReseedCertificates([]string{filepath.Join(root, "missing")}); err == nil {
		t.Fatal("missing packaged reseed certificates were accepted")
	}
}

func TestManagedI2PDRejectsUnexpectedTunnelDefinitions(t *testing.T) {
	directory := t.TempDir()
	if err := requireEmptyDirectory(directory); err != nil {
		t.Fatalf("empty tunnel directory was rejected: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, "external.conf"), []byte("[eepsite]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := requireEmptyDirectory(directory); err == nil {
		t.Fatal("unexpected tunnel definition was accepted")
	}
}
