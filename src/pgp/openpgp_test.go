package pgp

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func newTestKeyPair(t *testing.T, identity string) KeyPair {
	t.Helper()
	pair, err := GenerateKeyPair(identity, time.Now().UTC().Add(2*365*24*time.Hour))
	if err != nil {
		t.Fatalf("GenerateKeyPair(%q): %v", identity, err)
	}
	return pair
}

func TestGenerateKeyPairAndFingerprint(t *testing.T) {
	pair := newTestKeyPair(t, "WordList Security <security@example.test>")
	if len(pair.Public) == 0 || len(pair.Private) == 0 {
		t.Fatal("generated keypair armor is empty")
	}
	if len(pair.Fingerprint) != 40 || pair.Fingerprint != strings.ToUpper(pair.Fingerprint) {
		t.Fatalf("fingerprint = %q, want 40 uppercase hexadecimal characters", pair.Fingerprint)
	}
	if pair.CreatedAt.IsZero() || !pair.ExpiresAt.After(pair.CreatedAt) {
		t.Fatalf("invalid key timestamps: created=%s expires=%s", pair.CreatedAt, pair.ExpiresAt)
	}
	if err := ValidateKeyPair(pair.Public, pair.Private); err != nil {
		t.Fatalf("ValidateKeyPair(generated pair): %v", err)
	}
	fingerprint, err := Fingerprint(pair.Public)
	if err != nil {
		t.Fatalf("Fingerprint(generated public key): %v", err)
	}
	if fingerprint != pair.Fingerprint {
		t.Fatalf("Fingerprint() = %q, generated fingerprint = %q", fingerprint, pair.Fingerprint)
	}
}

func TestImportPrivateKeyPreservesIdentityAndFingerprint(t *testing.T) {
	original := newTestKeyPair(t, "WordList Security <security@wordlist.apimgr.us>")
	imported, err := ImportPrivateKey(original.Private)
	if err != nil {
		t.Fatalf("ImportPrivateKey(): %v", err)
	}
	if imported.Fingerprint != original.Fingerprint || imported.IdentityEmail != "security@wordlist.apimgr.us" || !imported.ExpiresAt.Equal(original.ExpiresAt) {
		t.Fatalf("imported metadata = %+v, original = %+v", imported, original)
	}
	if err := ValidateKeyPair(imported.Public, imported.Private); err != nil {
		t.Fatalf("imported pair is invalid: %v", err)
	}
	for _, invalid := range [][]byte{nil, []byte("not armor"), original.Public} {
		if _, err := ImportPrivateKey(invalid); err == nil {
			t.Errorf("ImportPrivateKey(%q) accepted invalid private material", invalid)
		}
	}
}

func TestGenerateKeyPairRejectsInvalidIdentityAndExpiry(t *testing.T) {
	future := time.Now().UTC().Add(24 * time.Hour)
	for _, identity := range []string{"", "not-an-email", "security@example.test\nInjected: value"} {
		t.Run("identity/"+strings.ReplaceAll(identity, "\n", "newline"), func(t *testing.T) {
			if _, err := GenerateKeyPair(identity, future); err == nil {
				t.Fatal("GenerateKeyPair() accepted an invalid identity")
			}
		})
	}
	for name, expiresAt := range map[string]time.Time{
		"past":    time.Now().UTC().Add(-time.Hour),
		"too_far": time.Now().UTC().Add(11 * 365 * 24 * time.Hour),
		"zero":    {},
	} {
		t.Run("expiry/"+name, func(t *testing.T) {
			if _, err := GenerateKeyPair("security@example.test", expiresAt); err == nil {
				t.Fatal("GenerateKeyPair() accepted an invalid expiration")
			}
		})
	}
}

func TestValidateKeyPairRejectsMalformedAndMismatchedKeys(t *testing.T) {
	first := newTestKeyPair(t, "first@example.test")
	second := newTestKeyPair(t, "second@example.test")
	for name, pair := range map[string]KeyPair{
		"empty":     {},
		"malformed": {Public: []byte("not armor"), Private: first.Private},
		"mismatch":  {Public: first.Public, Private: second.Private},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateKeyPair(pair.Public, pair.Private); err == nil {
				t.Fatal("ValidateKeyPair() accepted invalid key material")
			}
		})
	}
}

func TestFingerprintRejectsInvalidArmor(t *testing.T) {
	for _, input := range [][]byte{nil, []byte("not a public key"), []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n")} {
		if _, err := Fingerprint(input); err == nil {
			t.Fatalf("Fingerprint(%q) succeeded for invalid armor", input)
		}
	}
}

func TestRotatedPublicKeySignature(t *testing.T) {
	oldPair := newTestKeyPair(t, "security@example.test")
	newPair := newTestKeyPair(t, "security@example.test")
	otherNewPair := newTestKeyPair(t, "security@example.test")
	signature, err := SignRotatedPublicKey(oldPair.Private, newPair.Public)
	if err != nil {
		t.Fatalf("SignRotatedPublicKey(): %v", err)
	}
	if err := VerifyRotatedPublicKey(oldPair.Public, newPair.Public, signature); err != nil {
		t.Fatalf("VerifyRotatedPublicKey(valid signature): %v", err)
	}

	tampered := bytes.Clone(newPair.Public)
	for i, b := range tampered {
		if b >= 'A' && b <= 'Z' {
			tampered[i] = b + ('a' - 'A')
			break
		}
	}
	if err := VerifyRotatedPublicKey(oldPair.Public, tampered, signature); err == nil {
		t.Fatal("VerifyRotatedPublicKey() accepted altered public-key armor")
	}
	if err := VerifyRotatedPublicKey(oldPair.Public, otherNewPair.Public, signature); err == nil {
		t.Fatal("VerifyRotatedPublicKey() accepted a signature over a different valid public key")
	}
	if err := VerifyRotatedPublicKey(newPair.Public, newPair.Public, signature); err == nil {
		t.Fatal("VerifyRotatedPublicKey() accepted a signature from a different previous key")
	}
}

func TestRotatedPublicKeySignatureRejectsInvalidInputs(t *testing.T) {
	pair := newTestKeyPair(t, "security@example.test")
	for _, test := range []struct {
		name string
		old  []byte
		new  []byte
	}{
		{name: "missing previous private", new: pair.Public},
		{name: "invalid new public", old: pair.Private, new: []byte("invalid")},
	} {
		t.Run("sign/"+test.name, func(t *testing.T) {
			if _, err := SignRotatedPublicKey(test.old, test.new); err == nil {
				t.Fatal("SignRotatedPublicKey() accepted invalid input")
			}
		})
	}
	for name, args := range map[string][3][]byte{
		"invalid previous public": {[]byte("invalid"), pair.Public, []byte("invalid")},
		"invalid new public":      {pair.Public, []byte("invalid"), []byte("invalid")},
		"invalid signature":       {pair.Public, pair.Public, []byte("invalid")},
	} {
		t.Run("verify/"+name, func(t *testing.T) {
			if err := VerifyRotatedPublicKey(args[0], args[1], args[2]); err == nil {
				t.Fatal("VerifyRotatedPublicKey() accepted invalid input")
			}
		})
	}
}

func TestEncryptDecryptMessage(t *testing.T) {
	pair := newTestKeyPair(t, "security@example.test")
	for _, plaintext := range [][]byte{
		[]byte("security report: private details"),
		{},
		bytes.Repeat([]byte("wordlist"), 4096),
	} {
		message, err := EncryptMessage(pair.Public, plaintext)
		if err != nil {
			t.Fatalf("EncryptMessage(%d bytes): %v", len(plaintext), err)
		}
		if !bytes.Contains(message, []byte("-----BEGIN PGP MESSAGE-----")) {
			t.Fatal("EncryptMessage() did not return armored PGP MESSAGE data")
		}
		decrypted, err := DecryptMessage(pair.Private, message)
		if err != nil {
			t.Fatalf("DecryptMessage(%d bytes): %v", len(plaintext), err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("round trip changed plaintext of %d bytes", len(plaintext))
		}
	}
}

func TestEncryptDecryptRejectInvalidInputs(t *testing.T) {
	pair := newTestKeyPair(t, "security@example.test")
	other := newTestKeyPair(t, "other@example.test")
	if _, err := EncryptMessage(nil, []byte("report")); err == nil {
		t.Fatal("EncryptMessage() accepted an invalid public key")
	}
	if _, err := EncryptMessage(pair.Public, bytes.Repeat([]byte("x"), maxOpenPGPPlaintext+1)); err == nil {
		t.Fatal("EncryptMessage() accepted plaintext above its size limit")
	}
	message, err := EncryptMessage(pair.Public, []byte("report"))
	if err != nil {
		t.Fatalf("EncryptMessage(): %v", err)
	}
	for name, args := range map[string][2][]byte{
		"empty message":          {pair.Private, nil},
		"invalid private key":    {[]byte("invalid"), message},
		"invalid message armor":  {pair.Private, []byte("not armor")},
		"wrong recipient key":    {other.Private, message},
		"oversized armored data": {pair.Private, bytes.Repeat([]byte("x"), maxOpenPGPMessage+1)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecryptMessage(args[0], args[1]); err == nil {
				t.Fatal("DecryptMessage() accepted invalid input")
			}
		})
	}
	if _, err := DecryptMessage(pair.Private, pair.Public); err == nil {
		t.Fatal("DecryptMessage() accepted a public key instead of a message")
	}
}
