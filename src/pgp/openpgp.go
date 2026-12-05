package pgp

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

const maxOpenPGPPlaintext = 1 << 20
const maxOpenPGPMessage = 8 << 20

// KeyPair contains an ASCII-armored OpenPGP pair and its public metadata.
// Private is plaintext armor only in memory; persist it with Files.SavePair.
type KeyPair struct {
	Public        []byte
	Private       []byte
	Fingerprint   string
	IdentityEmail string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// GenerateKeyPair creates a v4 Ed25519 signing key with a Curve25519
// encryption subkey and the supplied identity and expiration time.
func GenerateKeyPair(identity string, expiresAt time.Time) (KeyPair, error) {
	address, err := mail.ParseAddress(strings.TrimSpace(identity))
	if err != nil || address.Address == "" || strings.ContainsAny(address.Address, "\r\n\x00") {
		return KeyPair{}, errors.New("a valid OpenPGP identity email address is required")
	}
	name := strings.TrimSpace(address.Name)
	if name == "" {
		name = address.Address
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiresAt = expiresAt.UTC().Truncate(time.Second)
	lifetime := expiresAt.Sub(now)
	if lifetime <= 0 || lifetime > 10*365*24*time.Hour {
		return KeyPair{}, errors.New("OpenPGP key expiration must be in the future and within ten years")
	}
	config := &packet.Config{
		Algorithm:       packet.PubKeyAlgoEdDSA,
		Curve:           packet.Curve25519,
		DefaultHash:     crypto.SHA256,
		DefaultCipher:   packet.CipherAES256,
		KeyLifetimeSecs: uint32(lifetime / time.Second),
		V6Keys:          false,
		Time:            func() time.Time { return now },
	}
	entity, err := openpgp.NewEntity(name, "", address.Address, config)
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate OpenPGP keypair: %w", err)
	}
	public, err := marshalEntity(entity, false)
	if err != nil {
		return KeyPair{}, err
	}
	private, err := marshalEntity(entity, true)
	if err != nil {
		return KeyPair{}, err
	}
	fingerprint, err := entityFingerprint(entity)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{Public: public, Private: private, Fingerprint: fingerprint, IdentityEmail: address.Address, CreatedAt: now, ExpiresAt: expiresAt}, nil
}

// Fingerprint returns the uppercase, forty-character OpenPGP v4 fingerprint.
func Fingerprint(publicArmor []byte) (string, error) {
	entity, err := readEntity(publicArmor, openpgp.PublicKeyType)
	if err != nil {
		return "", err
	}
	return entityFingerprint(entity)
}

// ValidateKeyPair verifies the v4 identity and signing/encryption algorithms
// in an armored public/private pair.
func ValidateKeyPair(publicArmor, privateArmor []byte) error {
	public, err := readEntity(publicArmor, openpgp.PublicKeyType)
	if err != nil {
		return fmt.Errorf("read OpenPGP public key: %w", err)
	}
	private, err := readEntity(privateArmor, openpgp.PrivateKeyType)
	if err != nil {
		return fmt.Errorf("read OpenPGP private key: %w", err)
	}
	publicFingerprint, err := entityFingerprint(public)
	if err != nil {
		return err
	}
	privateFingerprint, err := entityFingerprint(private)
	if err != nil {
		return err
	}
	if publicFingerprint != privateFingerprint {
		return errors.New("OpenPGP public and private fingerprints do not match")
	}
	if public.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA || private.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEdDSA {
		return errors.New("OpenPGP primary key must use Ed25519 signing")
	}
	for _, entity := range []*openpgp.Entity{public, private} {
		found := false
		for _, subkey := range entity.Subkeys {
			curve, curveErr := subkey.PublicKey.Curve()
			if subkey.PublicKey.PubKeyAlgo == packet.PubKeyAlgoECDH && curveErr == nil && curve == packet.Curve25519 && subkey.Sig.FlagEncryptCommunications {
				found = true
				break
			}
		}
		if !found {
			return errors.New("OpenPGP keypair must contain a Curve25519 encryption subkey")
		}
	}
	return nil
}

// ImportPrivateKey derives public material and metadata from an unencrypted
// ASCII-armored private key without changing its key identity.
func ImportPrivateKey(privateArmor []byte) (KeyPair, error) {
	entity, err := readEntity(privateArmor, openpgp.PrivateKeyType)
	if err != nil {
		return KeyPair{}, fmt.Errorf("read imported OpenPGP private key: %w", err)
	}
	if entity.PrivateKey == nil || entity.PrivateKey.Encrypted {
		return KeyPair{}, errors.New("imported OpenPGP private key must be unlocked")
	}
	for _, subkey := range entity.Subkeys {
		if subkey.PrivateKey == nil || subkey.PrivateKey.Encrypted {
			return KeyPair{}, errors.New("imported OpenPGP encryption subkey must be unlocked")
		}
	}
	public, err := marshalEntity(entity, false)
	if err != nil {
		return KeyPair{}, err
	}
	if err := ValidateKeyPair(public, privateArmor); err != nil {
		return KeyPair{}, err
	}
	fingerprint, err := entityFingerprint(entity)
	if err != nil {
		return KeyPair{}, err
	}
	created := entity.PrimaryKey.CreationTime.UTC()
	expires := time.Time{}
	for _, identity := range entity.Identities {
		if identity.SelfSignature != nil && identity.SelfSignature.KeyLifetimeSecs != nil && *identity.SelfSignature.KeyLifetimeSecs != 0 {
			expires = created.Add(time.Duration(*identity.SelfSignature.KeyLifetimeSecs) * time.Second)
			break
		}
	}
	identityEmail := ""
	for _, identity := range entity.Identities {
		if identity.UserId != nil && identity.UserId.Email != "" {
			identityEmail = identity.UserId.Email
			break
		}
	}
	return KeyPair{Public: public, Private: append([]byte(nil), privateArmor...), Fingerprint: fingerprint, IdentityEmail: identityEmail, CreatedAt: created, ExpiresAt: expires}, nil
}

// SignRotatedPublicKey cross-certifies the new public-key armor with the old
// private key and returns an armored detached signature.
func SignRotatedPublicKey(oldPrivateArmor, newPublicArmor []byte) ([]byte, error) {
	oldKey, err := readEntity(oldPrivateArmor, openpgp.PrivateKeyType)
	if err != nil {
		return nil, fmt.Errorf("read previous OpenPGP private key: %w", err)
	}
	if _, err := readEntity(newPublicArmor, openpgp.PublicKeyType); err != nil {
		return nil, fmt.Errorf("read rotated OpenPGP public key: %w", err)
	}
	var signature bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&signature, oldKey, bytes.NewReader(newPublicArmor), &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		return nil, fmt.Errorf("sign rotated OpenPGP public key: %w", err)
	}
	return signature.Bytes(), nil
}

// VerifyRotatedPublicKey verifies a detached signature made by the previous
// public key over the complete new public-key armor.
func VerifyRotatedPublicKey(oldPublicArmor, newPublicArmor, signatureArmor []byte) error {
	oldKey, err := readEntity(oldPublicArmor, openpgp.PublicKeyType)
	if err != nil {
		return fmt.Errorf("read previous OpenPGP public key: %w", err)
	}
	if _, err := readEntity(newPublicArmor, openpgp.PublicKeyType); err != nil {
		return fmt.Errorf("read rotated OpenPGP public key: %w", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(openpgp.EntityList{oldKey}, bytes.NewReader(newPublicArmor), bytes.NewReader(signatureArmor), &packet.Config{DefaultHash: crypto.SHA256}); err != nil {
		return errors.New("rotated OpenPGP public-key signature is invalid")
	}
	return nil
}

// EncryptMessage encrypts bounded plaintext to the recipient's Curve25519
// subkey and returns an ASCII-armored PGP MESSAGE.
func EncryptMessage(publicArmor, plaintext []byte) ([]byte, error) {
	if len(plaintext) > maxOpenPGPPlaintext {
		return nil, errors.New("OpenPGP plaintext exceeds the size limit")
	}
	recipient, err := readEntity(publicArmor, openpgp.PublicKeyType)
	if err != nil {
		return nil, fmt.Errorf("read OpenPGP recipient: %w", err)
	}
	if _, ok := recipient.EncryptionKey(time.Now()); !ok {
		return nil, errors.New("OpenPGP recipient has no valid encryption key")
	}
	var output bytes.Buffer
	armored, err := armor.Encode(&output, "PGP MESSAGE", nil)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenPGP armor: %w", err)
	}
	message, err := openpgp.Encrypt(armored, openpgp.EntityList{recipient}, nil, nil, &packet.Config{DefaultCipher: packet.CipherAES256, DefaultHash: crypto.SHA256})
	if err != nil {
		_ = armored.Close()
		return nil, fmt.Errorf("initialize OpenPGP encryption: %w", err)
	}
	if _, err := message.Write(plaintext); err != nil {
		_ = message.Close()
		_ = armored.Close()
		return nil, fmt.Errorf("encrypt OpenPGP message: %w", err)
	}
	if err := message.Close(); err != nil {
		_ = armored.Close()
		return nil, fmt.Errorf("finish OpenPGP encryption: %w", err)
	}
	if err := armored.Close(); err != nil {
		return nil, fmt.Errorf("finish OpenPGP armor: %w", err)
	}
	return output.Bytes(), nil
}

// DecryptMessage decrypts an armored PGP MESSAGE with the matching private
// key and reads through EOF so OpenPGP integrity checks are completed.
func DecryptMessage(privateArmor, messageArmor []byte) ([]byte, error) {
	if len(messageArmor) == 0 || len(messageArmor) > maxOpenPGPMessage {
		return nil, errors.New("OpenPGP message size is invalid")
	}
	private, err := readEntity(privateArmor, openpgp.PrivateKeyType)
	if err != nil {
		return nil, fmt.Errorf("read OpenPGP private key: %w", err)
	}
	block, err := armor.Decode(bytes.NewReader(messageArmor))
	if err != nil || block.Type != "PGP MESSAGE" {
		return nil, errors.New("OpenPGP message is not valid ASCII armor")
	}
	decompressedLimit := int64(maxOpenPGPPlaintext)
	details, err := openpgp.ReadMessage(block.Body, openpgp.EntityList{private}, nil, &packet.Config{MaxDecompressedMessageSize: &decompressedLimit})
	if err != nil {
		return nil, errors.New("OpenPGP message could not be decrypted")
	}
	if !details.IsEncrypted {
		return nil, errors.New("OpenPGP message is not encrypted")
	}
	plaintext, err := io.ReadAll(io.LimitReader(details.UnverifiedBody, maxOpenPGPPlaintext+1))
	if err != nil {
		return nil, errors.New("OpenPGP message integrity verification failed")
	}
	if len(plaintext) > maxOpenPGPPlaintext {
		return nil, errors.New("decrypted OpenPGP message exceeds the size limit")
	}
	if details.SignatureError != nil {
		return nil, errors.New("OpenPGP message signature is invalid")
	}
	return plaintext, nil
}

func readEntity(data []byte, expectedArmor string) (*openpgp.Entity, error) {
	if len(data) == 0 || len(data) > maxOpenPGPMessage {
		return nil, errors.New("OpenPGP armor size is invalid")
	}
	block, err := armor.Decode(bytes.NewReader(data))
	if err != nil || block.Type != expectedArmor {
		return nil, errors.New("OpenPGP armor has an unexpected type")
	}
	entities, err := openpgp.ReadKeyRing(block.Body)
	if err != nil || len(entities) != 1 || entities[0] == nil || entities[0].PrimaryKey == nil {
		return nil, errors.New("OpenPGP key armor is invalid")
	}
	return entities[0], nil
}

func marshalEntity(entity *openpgp.Entity, private bool) ([]byte, error) {
	var output bytes.Buffer
	armorType := openpgp.PublicKeyType
	if private {
		armorType = openpgp.PrivateKeyType
	}
	writer, err := armor.Encode(&output, armorType, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenPGP key armor: %w", err)
	}
	if private {
		err = entity.SerializePrivate(writer, nil)
	} else {
		err = entity.Serialize(writer)
	}
	if err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("serialize OpenPGP key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish OpenPGP key armor: %w", err)
	}
	return output.Bytes(), nil
}

func entityFingerprint(entity *openpgp.Entity) (string, error) {
	if entity == nil || entity.PrimaryKey == nil || entity.PrimaryKey.Version != 4 || len(entity.PrimaryKey.Fingerprint) != 20 {
		return "", errors.New("OpenPGP key must have a v4 fingerprint")
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	if !validFingerprint(fingerprint) {
		return "", errors.New("OpenPGP key fingerprint is invalid")
	}
	return fingerprint, nil
}
