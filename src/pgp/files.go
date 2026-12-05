package pgp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	privateKeyFile       = "pgp.priv.asc.enc"
	publicKeyFile        = "pgp.pub.asc"
	stagedPrivateKeyFile = "pgp.priv.asc.enc.new"
	stagedPublicKeyFile  = "pgp.pub.asc.new"
	retiredPrivateFile   = "pgp.priv.old.asc.enc"
	retiredAtFile        = "pgp.priv.old.asc.enc.retired_at"
	privateFilePrefix    = "enc:v1:"
)

var privateKeyAAD = []byte("wordList PGP private key v1")

// Files manages project PGP key files beneath configDir/security. Installation
// secret is copied and used only to derive the private-key encryption key.
type Files struct {
	directory string
	key       [32]byte
}

// NewFiles creates or secures the PGP directory with private permissions.
func NewFiles(configDir string, installationSecret []byte) (*Files, error) {
	if strings.TrimSpace(configDir) == "" || len(installationSecret) != 32 {
		return nil, errors.New("PGP storage requires a configuration directory and 32-byte installation secret")
	}
	directory, err := filepath.Abs(filepath.Join(configDir, "security"))
	if err != nil {
		return nil, errors.New("resolve PGP storage directory")
	}
	if err := securePrivateDirectory(directory); err != nil {
		return nil, err
	}
	files := &Files{directory: directory}
	files.key = derivePrivateKeyEncryptionKey(installationSecret)
	return files, nil
}

// Directory returns the private key directory path.
func (files *Files) Directory() string {
	if files == nil {
		return ""
	}
	return files.directory
}

// LoadPair reads and validates the active public/private key pair.
func (files *Files) LoadPair() (KeyPair, error) {
	if files == nil {
		return KeyPair{}, errors.New("PGP storage is unavailable")
	}
	return files.loadPair(publicKeyFile, privateKeyFile)
}

// LoadPublic returns the active public key armor.
func (files *Files) LoadPublic() ([]byte, error) {
	if files == nil {
		return nil, errors.New("PGP storage is unavailable")
	}
	return files.read(publicKeyFile)
}

// SavePublicArchive keeps an armored public key available for durable
// keyserver retries after a later rotation changes the active key.
func (files *Files) SavePublicArchive(pair KeyPair) error {
	if files == nil || !validFingerprint(pair.Fingerprint) || !validArmored(pair.Public, "PUBLIC") {
		return errors.New("valid public keypair is required")
	}
	fingerprint, err := Fingerprint(pair.Public)
	if err != nil || fingerprint != pair.Fingerprint {
		return errors.New("public key fingerprint does not match archive name")
	}
	return files.writeAtomic("pgp.pub."+fingerprint+".asc", pair.Public)
}

// LoadPublicForFingerprint returns the active or archived public key matching
// fingerprint, for retry records that outlive a key rotation.
func (files *Files) LoadPublicForFingerprint(fingerprint string) ([]byte, error) {
	if files == nil || !validFingerprint(fingerprint) {
		return nil, errors.New("valid PGP fingerprint is required")
	}
	if pair, err := files.LoadPair(); err == nil && pair.Fingerprint == fingerprint {
		return pair.Public, nil
	}
	publicKey, err := files.read("pgp.pub." + fingerprint + ".asc")
	if err != nil {
		return nil, err
	}
	actual, err := Fingerprint(publicKey)
	if err != nil || actual != fingerprint {
		return nil, errors.New("archived PGP public key fingerprint does not match")
	}
	return publicKey, nil
}

// LoadPrivate decrypts the active private key into memory.
func (files *Files) LoadPrivate() ([]byte, error) {
	if files == nil {
		return nil, errors.New("PGP storage is unavailable")
	}
	return files.loadPrivate(privateKeyFile)
}

// ReencryptPrivateKey migrates the active private key from a previous
// installation secret to this Files value's current secret. It is idempotent.
func (files *Files) ReencryptPrivateKey(previousSecret []byte) error {
	if files == nil {
		return errors.New("PGP storage is unavailable")
	}
	path := files.path(privateKeyFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect PGP private key for secret rotation: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("PGP private key path must be a regular file")
	}
	if _, err := files.LoadPrivate(); err == nil {
		return nil
	}
	if len(previousSecret) != 32 {
		return errors.New("PGP private key cannot be decrypted after installation-secret grace expired")
	}
	previous := &Files{directory: files.directory, key: derivePrivateKeyEncryptionKey(previousSecret)}
	private, err := previous.LoadPrivate()
	if err != nil {
		return errors.New("PGP private key cannot be decrypted with the active or previous installation secret")
	}
	encoded, err := files.encryptPrivate(private)
	if err != nil {
		return errors.New("could not re-encrypt PGP private key")
	}
	if err := files.writeAtomic(privateKeyFile, []byte(encoded)); err != nil {
		return fmt.Errorf("write re-encrypted PGP private key: %w", err)
	}
	return syncDirectory(files.directory)
}

// SavePair writes an initial pair. Existing active keys are never overwritten.
func (files *Files) SavePair(pair KeyPair) error {
	if files == nil {
		return errors.New("PGP storage is unavailable")
	}
	if err := validatePair(pair); err != nil {
		return err
	}
	if files.exists(publicKeyFile) || files.exists(privateKeyFile) {
		return errors.New("an active PGP keypair already exists")
	}
	return files.writePair(publicKeyFile, privateKeyFile, pair)
}

// StagePair writes both files required for rotation before any DB transaction.
// If either write fails, both staged files are removed.
func (files *Files) StagePair(pair KeyPair) error {
	if files == nil {
		return errors.New("PGP storage is unavailable")
	}
	if err := validatePair(pair); err != nil {
		return err
	}
	_ = files.remove(stagedPublicKeyFile)
	_ = files.remove(stagedPrivateKeyFile)
	if err := files.writePair(stagedPublicKeyFile, stagedPrivateKeyFile, pair); err != nil {
		_ = files.remove(stagedPublicKeyFile)
		_ = files.remove(stagedPrivateKeyFile)
		return err
	}
	return nil
}

// CommitStaged promotes a fully validated staged pair. The prior private key
// is retained as the sole retired private key.
func (files *Files) CommitStaged() error {
	if files == nil {
		return errors.New("PGP storage is unavailable")
	}
	if _, err := files.loadPair(stagedPublicKeyFile, stagedPrivateKeyFile); err != nil {
		return errors.New("staged PGP keypair is incomplete or invalid")
	}
	if files.exists(privateKeyFile) {
		if err := files.markRetiredPrivate(time.Now().UTC()); err != nil {
			return fmt.Errorf("record retired PGP key time: %w", err)
		}
		if err := files.remove(retiredPrivateFile); err != nil {
			return err
		}
		if err := os.Rename(files.path(privateKeyFile), files.path(retiredPrivateFile)); err != nil {
			return errors.New("could not retain previous PGP private key")
		}
	}
	if err := os.Rename(files.path(stagedPublicKeyFile), files.path(publicKeyFile)); err != nil {
		return errors.New("could not install staged PGP public key")
	}
	if err := os.Rename(files.path(stagedPrivateKeyFile), files.path(privateKeyFile)); err != nil {
		return errors.New("could not install staged PGP private key")
	}
	return syncDirectory(files.directory)
}

// RecoverStaged finishes a committed rotation when the staged public-key
// fingerprint matches the DB commit marker. Partial or uncommitted staging is
// discarded. It returns true only when a committed pair was promoted.
func (files *Files) RecoverStaged(committedFingerprint string) (bool, error) {
	if files == nil {
		return false, errors.New("PGP storage is unavailable")
	}
	publicExists, privateExists := files.exists(stagedPublicKeyFile), files.exists(stagedPrivateKeyFile)
	if !publicExists && !privateExists {
		return false, nil
	}
	// A crash can occur after the public rename but before the staged private
	// key rename. The DB marker and active public fingerprint identify that
	// committed state, so complete the second rename instead of discarding it.
	if !publicExists && privateExists {
		activePublic, activeErr := files.read(publicKeyFile)
		activeFingerprint, fingerprintErr := Fingerprint(activePublic)
		if activeErr == nil && fingerprintErr == nil && strings.EqualFold(activeFingerprint, strings.TrimSpace(committedFingerprint)) {
			stagedPrivate, privateErr := files.loadPrivate(stagedPrivateKeyFile)
			if privateErr != nil || ValidateKeyPair(activePublic, stagedPrivate) != nil {
				return false, errors.New("committed staged PGP private key is invalid")
			}
			if files.exists(privateKeyFile) {
				if err := files.markRetiredPrivate(time.Now().UTC()); err != nil {
					return false, fmt.Errorf("record retired PGP key time: %w", err)
				}
				if err := files.remove(retiredPrivateFile); err != nil {
					return false, err
				}
				if err := os.Rename(files.path(privateKeyFile), files.path(retiredPrivateFile)); err != nil {
					return false, errors.New("could not retain previous PGP private key")
				}
			}
			if err := os.Rename(files.path(stagedPrivateKeyFile), files.path(privateKeyFile)); err != nil {
				return false, errors.New("could not install committed PGP private key")
			}
			if !files.exists(retiredAtFile) && files.exists(retiredPrivateFile) {
				if err := files.markRetiredPrivate(time.Now().UTC()); err != nil {
					return false, fmt.Errorf("record recovered retired PGP key time: %w", err)
				}
			}
			if err := syncDirectory(files.directory); err != nil {
				return false, err
			}
			return true, nil
		}
		return false, files.RemoveStaged()
	}
	if !publicExists || !privateExists {
		return false, files.RemoveStaged()
	}
	pair, err := files.loadPair(stagedPublicKeyFile, stagedPrivateKeyFile)
	if err != nil || !strings.EqualFold(pair.Fingerprint, strings.TrimSpace(committedFingerprint)) {
		return false, files.RemoveStaged()
	}
	if err := files.CommitStaged(); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveStaged discards both staged rotation files.
func (files *Files) RemoveStaged() error {
	if files == nil {
		return nil
	}
	for _, name := range []string{stagedPublicKeyFile, stagedPrivateKeyFile} {
		if err := files.remove(name); err != nil {
			return err
		}
	}
	return syncDirectory(files.directory)
}

// Delete removes active, staged, and retired key material while leaving caller
// owned database metadata and audit history intact.
func (files *Files) Delete() error {
	if files == nil {
		return nil
	}
	for _, name := range []string{publicKeyFile, privateKeyFile, stagedPublicKeyFile, stagedPrivateKeyFile, retiredPrivateFile, retiredAtFile} {
		if err := files.remove(name); err != nil {
			return err
		}
	}
	return syncDirectory(files.directory)
}

// RetireOldPrivate removes the previous encrypted private key after its grace period.
func (files *Files) RetireOldPrivate() error {
	if files == nil {
		return nil
	}
	if err := files.remove(retiredPrivateFile); err != nil {
		return err
	}
	if err := files.remove(retiredAtFile); err != nil {
		return err
	}
	return syncDirectory(files.directory)
}

func (files *Files) markRetiredPrivate(retiredAt time.Time) error {
	if files == nil || retiredAt.IsZero() {
		return errors.New("retired PGP key timestamp is required")
	}
	if err := files.writeAtomic(retiredAtFile, []byte(retiredAt.UTC().Format(time.RFC3339Nano)+"\n")); err != nil {
		return err
	}
	return syncDirectory(files.directory)
}

// LoadOldPrivate decrypts the retained previous private key while its grace period remains active.
func (files *Files) LoadOldPrivate() ([]byte, error) {
	if files == nil {
		return nil, errors.New("PGP storage is unavailable")
	}
	return files.loadPrivate(retiredPrivateFile)
}

func validatePair(pair KeyPair) error {
	if err := ValidateKeyPair(pair.Public, pair.Private); err != nil {
		return errors.New("PGP keypair is invalid")
	}
	fingerprint, err := Fingerprint(pair.Public)
	if err != nil || pair.Fingerprint != "" && !strings.EqualFold(pair.Fingerprint, fingerprint) {
		return errors.New("PGP keypair fingerprint does not match")
	}
	return nil
}

func (files *Files) writePair(publicName, privateName string, pair KeyPair) error {
	private, err := files.encryptPrivate(pair.Private)
	if err != nil {
		return errors.New("could not protect PGP private key")
	}
	if err := files.writeAtomic(publicName, pair.Public); err != nil {
		return fmt.Errorf("write PGP public key: %w", err)
	}
	if err := files.writeAtomic(privateName, []byte(private)); err != nil {
		_ = files.remove(publicName)
		return errors.New("write PGP private key failed")
	}
	return syncDirectory(files.directory)
}

func (files *Files) loadPair(publicName, privateName string) (KeyPair, error) {
	public, err := files.read(publicName)
	if err != nil {
		return KeyPair{}, err
	}
	private, err := files.loadPrivate(privateName)
	if err != nil {
		return KeyPair{}, err
	}
	if err := ValidateKeyPair(public, private); err != nil {
		return KeyPair{}, err
	}
	fingerprint, err := Fingerprint(public)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{Public: public, Private: private, Fingerprint: fingerprint}, nil
}

func (files *Files) loadPrivate(name string) ([]byte, error) {
	encoded, err := files.read(name)
	if err != nil {
		return nil, err
	}
	return files.decryptPrivate(string(encoded))
}

func (files *Files) encryptPrivate(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(files.key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, privateKeyAAD)
	return privateFilePrefix + base64.RawStdEncoding.EncodeToString(append(nonce, sealed...)), nil
}

func (files *Files) decryptPrivate(encoded string) ([]byte, error) {
	if !strings.HasPrefix(encoded, privateFilePrefix) {
		return nil, errors.New("encrypted PGP private key has an invalid format")
	}
	data, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(encoded, privateFilePrefix))
	if err != nil {
		return nil, errors.New("encrypted PGP private key has an invalid format")
	}
	block, err := aes.NewCipher(files.key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("encrypted PGP private key has an invalid format")
	}
	plaintext, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], privateKeyAAD)
	if err != nil {
		return nil, errors.New("encrypted PGP private key could not be decrypted")
	}
	return plaintext, nil
}

func derivePrivateKeyEncryptionKey(installationSecret []byte) [32]byte {
	mac := hmac.New(sha256.New, installationSecret)
	_, _ = mac.Write([]byte("wordList PGP private-key encryption v1"))
	var key [32]byte
	copy(key[:], mac.Sum(nil))
	return key
}

func securePrivateDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return errors.New("create PGP private directory")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("PGP private directory must be a real directory")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return errors.New("secure PGP private directory")
	}
	return nil
}

func (files *Files) path(name string) string { return filepath.Join(files.directory, name) }

func (files *Files) exists(name string) bool {
	info, err := os.Lstat(files.path(name))
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func (files *Files) read(name string) (content []byte, returnErr error) {
	path := files.path(name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("PGP key path must be a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, errors.New("secure PGP key file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("close PGP key file: %w", err))
		}
	}()
	content, err = io.ReadAll(io.LimitReader(file, maxOpenPGPMessage+1))
	if err != nil || len(content) > maxOpenPGPMessage {
		return nil, errors.New("PGP key file is unreadable or too large")
	}
	return content, nil
}

func (files *Files) writeAtomic(name string, data []byte) (returnErr error) {
	temporary, err := os.CreateTemp(files.directory, ".pgp-key-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary PGP key file: %w", err))
		}
	}()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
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
	if err := os.Rename(temporaryPath, files.path(name)); err != nil {
		return err
	}
	return nil
}

func (files *Files) remove(name string) error {
	path := files.path(name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to remove a non-regular PGP key path")
	}
	return os.Remove(path)
}

func syncDirectory(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return err
	}
	syncErr := handle.Sync()
	closeErr := handle.Close()
	return errors.Join(syncErr, closeErr)
}
