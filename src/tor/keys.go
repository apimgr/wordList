package tor

import (
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/cretz/bine/torutil"
	"github.com/cretz/bine/torutil/ed25519"
)

// ReadKeyDirectory validates a Tor v3 hidden-service key directory and returns its address and private key bytes.
func ReadKeyDirectory(directory string) (string, []byte, error) {
	if !filepath.IsAbs(directory) {
		return "", nil, errors.New("key directory path must be absolute")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", nil, errors.New("tor key path must be a readable directory")
	}
	secret, err := readPrivateKeyFile(filepath.Join(directory, "hs_ed25519_secret_key"), torV3SecretHeader, 64)
	if err != nil {
		return "", nil, err
	}
	public, err := readPrivateKeyFile(filepath.Join(directory, "hs_ed25519_public_key"), torV3PublicHeader, 32)
	if err != nil {
		return "", nil, err
	}
	hostname, err := os.ReadFile(filepath.Join(directory, "hostname"))
	if err != nil {
		return "", nil, errors.New("tor key directory is missing hostname")
	}
	keyPair := ed25519.PrivateKey(secret).KeyPair()
	if subtle.ConstantTimeCompare(keyPair.PublicKey(), public) != 1 {
		return "", nil, errors.New("tor public key does not match its private key")
	}
	address := torutil.OnionServiceIDFromV3PublicKey(keyPair.PublicKey()) + ".onion"
	if strings.TrimSpace(string(hostname)) != address {
		return "", nil, errors.New("tor hostname does not match the key pair")
	}
	return address, secret, nil
}

func readPrivateKeyFile(path, header string, size int) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("tor key directory contains a missing or invalid key file")
	}
	if info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("tor private key file permissions must be owner-only")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != len(header)+size || string(data[:len(header)]) != header {
		return nil, errors.New("tor key file is malformed")
	}
	return append([]byte(nil), data[len(header):]...), nil
}
