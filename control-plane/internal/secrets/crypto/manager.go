package crypto

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// ErrUnknownKEKVersion indicates a DEK was wrapped with a KEK version not loaded in KeyManager.
var ErrUnknownKEKVersion = errors.New("unknown master KEK version")

// KeyManager wraps and unwraps per-project Data Encryption Keys (DEKs) using a versioned
// keyring of Master Key Encryption Keys (KEKs), as well as encrypting and decrypting
// individual secret values with Associated Authenticated Data (AAD).
type KeyManager struct {
	keks       map[int][]byte
	kekVersion int
}

// NewKeyManager constructs a KeyManager from a raw 32-byte active master KEK and version number.
func NewKeyManager(masterKEK []byte, version int) (*KeyManager, error) {
	if len(masterKEK) != AES256KeySize {
		return nil, ErrInvalidKeySize
	}
	if version <= 0 {
		version = 1
	}
	cp := make([]byte, AES256KeySize)
	copy(cp, masterKEK)
	return &KeyManager{
		keks:       map[int][]byte{version: cp},
		kekVersion: version,
	}, nil
}

func readHexKEKFile(path string) ([]byte, error) {
	trimmedPath := strings.TrimSpace(path)
	if trimmedPath == "" {
		return nil, errors.New("master KEK path is empty")
	}

	raw, err := os.ReadFile(trimmedPath)
	if err != nil && !filepath.IsAbs(trimmedPath) {
		if alt, altErr := os.ReadFile(filepath.Join("..", trimmedPath)); altErr == nil {
			raw = alt
			err = nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("read master KEK file: %w", err)
	}

	clean := strings.TrimSpace(string(raw))
	key, err := hex.DecodeString(clean)
	if err != nil {
		return nil, errors.New("decode master KEK: file does not contain valid hexadecimal characters")
	}
	if len(key) != AES256KeySize {
		return nil, fmt.Errorf("master KEK must be exactly %d bytes (64 hex characters), got %d bytes", AES256KeySize, len(key))
	}
	return key, nil
}

// NewKeyManagerFromPath loads a 64-character hex-encoded 32-byte Master KEK from disk.
// If path is relative and not found in the current working directory, it also checks `../<path>`.
func NewKeyManagerFromPath(path string, version int) (*KeyManager, error) {
	key, err := readHexKEKFile(path)
	if err != nil {
		return nil, err
	}
	return NewKeyManager(key, version)
}

// RegisterKEK adds an additional (e.g. rotated/previous) 32-byte KEK version to the keyring
// so DEKs wrapped under older KEK versions can still be unwrapped after rotation.
func (km *KeyManager) RegisterKEK(version int, rawKey []byte) error {
	if km == nil {
		return ErrInvalidKeySize
	}
	if version <= 0 {
		return fmt.Errorf("kek version must be positive, got %d", version)
	}
	if len(rawKey) != AES256KeySize {
		return ErrInvalidKeySize
	}
	if km.keks == nil {
		km.keks = make(map[int][]byte)
	}
	cp := make([]byte, AES256KeySize)
	copy(cp, rawKey)
	km.keks[version] = cp
	return nil
}

// RegisterKEKFromPath loads a hex-encoded 32-byte KEK from disk and registers it under version.
func (km *KeyManager) RegisterKEKFromPath(version int, path string) error {
	key, err := readHexKEKFile(path)
	if err != nil {
		return err
	}
	return km.RegisterKEK(version, key)
}

// LoadPreviousKEKs parses a comma-separated list of "<version>:<path>" entries
// (e.g. "1:keys/kr0n-kek-v1.key,2:keys/kr0n-kek-v2.key") and registers them in the keyring.
func (km *KeyManager) LoadPreviousKEKs(spec string) error {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil
	}
	for _, entry := range strings.Split(trimmed, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		verStr, path, ok := strings.Cut(entry, ":")
		if !ok || strings.TrimSpace(verStr) == "" || strings.TrimSpace(path) == "" {
			return fmt.Errorf("invalid previous KEK entry %q (expected version:path)", entry)
		}
		ver, err := strconv.Atoi(strings.TrimSpace(verStr))
		if err != nil || ver <= 0 {
			return fmt.Errorf("invalid previous KEK version %q: %w", verStr, err)
		}
		if err := km.RegisterKEKFromPath(ver, strings.TrimSpace(path)); err != nil {
			return fmt.Errorf("load previous KEK v%d: %w", ver, err)
		}
	}
	return nil
}

// KEKVersion returns the active Master KEK version number.
func (km *KeyManager) KEKVersion() int {
	if km == nil || km.kekVersion <= 0 {
		return 1
	}
	return km.kekVersion
}

// DEKAAD constructs Associated Authenticated Data binding a wrapped DEK to its owning projectID.
func DEKAAD(projectID uuid.UUID) []byte {
	return []byte(projectID.String() + ":project-dek")
}

// SecretAAD constructs Associated Authenticated Data binding an encrypted secret value to its project, environment, and key name.
func SecretAAD(projectID uuid.UUID, environment, secretKey string) []byte {
	return []byte(projectID.String() + ":" + environment + ":" + secretKey)
}

// WrapDEK encrypts a 32-byte project DEK using the active Master KEK and project-bound AAD.
func (km *KeyManager) WrapDEK(projectID uuid.UUID, dek []byte) (encryptedDEK, nonce []byte, err error) {
	if km == nil {
		return nil, nil, ErrInvalidKeySize
	}
	activeKEK := km.keks[km.KEKVersion()]
	if len(activeKEK) != AES256KeySize {
		return nil, nil, ErrInvalidKeySize
	}
	if len(dek) != AES256KeySize {
		return nil, nil, ErrInvalidKeySize
	}
	return EncryptGCM(activeKEK, dek, DEKAAD(projectID))
}

// UnwrapDEK decrypts and authenticates a project DEK using the active Master KEK and project-bound AAD.
func (km *KeyManager) UnwrapDEK(projectID uuid.UUID, encryptedDEK, nonce []byte) ([]byte, error) {
	if km == nil {
		return nil, ErrInvalidKeySize
	}
	return km.UnwrapDEKWithVersion(projectID, km.KEKVersion(), encryptedDEK, nonce)
}

// UnwrapDEKWithVersion decrypts and authenticates a project DEK using the KEK registered
// under kekVersion (falling back to the active version if kekVersion <= 0).
func (km *KeyManager) UnwrapDEKWithVersion(projectID uuid.UUID, kekVersion int, encryptedDEK, nonce []byte) ([]byte, error) {
	if km == nil {
		return nil, ErrInvalidKeySize
	}
	if kekVersion <= 0 {
		kekVersion = km.KEKVersion()
	}
	kek, ok := km.keks[kekVersion]
	if !ok || len(kek) != AES256KeySize {
		return nil, fmt.Errorf("%w: v%d", ErrUnknownKEKVersion, kekVersion)
	}
	return DecryptGCM(kek, encryptedDEK, nonce, DEKAAD(projectID))
}

// EncryptSecret encrypts a secret plaintext value using a 32-byte project DEK and AAD bound to (projectID, environment, secretKey).
func EncryptSecret(dek []byte, projectID uuid.UUID, environment, secretKey, plaintext string) (ciphertext, nonce []byte, err error) {
	aad := SecretAAD(projectID, environment, secretKey)
	return EncryptGCM(dek, []byte(plaintext), aad)
}

// DecryptSecret decrypts and authenticates a secret value using a 32-byte project DEK and AAD bound to (projectID, environment, secretKey).
func DecryptSecret(dek []byte, projectID uuid.UUID, environment, secretKey string, ciphertext, nonce []byte) (string, error) {
	aad := SecretAAD(projectID, environment, secretKey)
	plain, err := DecryptGCM(dek, ciphertext, nonce, aad)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
