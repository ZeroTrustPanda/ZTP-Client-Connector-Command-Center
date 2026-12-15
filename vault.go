package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

// The client secret is kept in secrets.enc, encrypted with AES-256-GCM. The key is made from a
// password the user chooses (PBKDF2-HMAC-SHA256) and is held in memory only: no key file, no
// copy of the password and no readable secret is written to disk. After a restart the vault is
// locked until the password is entered, unless COMMAND_CENTER_PASSWORD supplies it.
const (
	vaultFile       = "secrets.enc"
	vaultIterations = 600_000
	vaultMinPass    = 12
	passwordEnv     = "COMMAND_CENTER_PASSWORD"
	secretClient    = "client_secret"
)

// vaultAAD is bound into every record, so a record from another program cannot be swapped in.
// vaultIters is the work factor for new vaults. Tests lower it; a vault is always opened with
// the count stored in its own file.
var vaultIters = vaultIterations

var vaultAAD = []byte("ztp-client-connector-command-center-vault-v1")

var (
	errVaultLocked   = errors.New("The saved client secret is locked. Enter your password to unlock it.")
	errVaultPassword = errors.New("Wrong password.")
	errVaultExists   = errors.New("A password is already set. Unlock with it, or change it in Settings.")
	errVaultShort    = errors.New("Use at least 12 characters for the password.")
)

// vaultRecord is the file format.
type vaultRecord struct {
	V          int    `json:"v"`
	Cipher     string `json:"cipher"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Data       []byte `json:"data"`
}

// Vault is the encrypted secret store.
type Vault struct {
	mu      sync.Mutex
	path    string
	persist bool
	key     []byte // nil while locked
	salt    []byte
	iters   int
	secrets map[string]string
}

// NewVault returns the store for path. Nothing is read until Unlock.
func NewVault(path string, persist bool) *Vault {
	return &Vault{path: path, persist: persist}
}

func deriveKey(password string, salt []byte, iterations int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, iterations, 32)
}

// Exists reports whether a password has been set (the vault file is there, or open in memory).
func (v *Vault) Exists() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.existsLocked()
}

func (v *Vault) existsLocked() bool {
	if v.key != nil {
		return true
	}
	if !v.persist {
		return false
	}
	_, err := os.Stat(v.path)
	return err == nil
}

// Unlocked reports whether the secrets are readable right now.
func (v *Vault) Unlocked() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.key != nil
}

// Create sets the password for a new, empty vault.
func (v *Vault) Create(password string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.existsLocked() {
		return errVaultExists
	}
	return v.rekeyLocked(password, map[string]string{})
}

// rekeyLocked derives a fresh key from password and writes secrets under it.
func (v *Vault) rekeyLocked(password string, secrets map[string]string) error {
	if utf8.RuneCountInString(password) < vaultMinPass {
		return errVaultShort
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key, err := deriveKey(password, salt, vaultIters)
	if err != nil {
		return err
	}
	oldKey, oldSalt, oldSecrets := v.key, v.salt, v.secrets
	v.key, v.salt, v.iters, v.secrets = key, salt, vaultIters, secrets
	if err := v.saveLocked(); err != nil {
		v.key, v.salt, v.secrets = oldKey, oldSalt, oldSecrets
		return err
	}
	return nil
}

// Unlock opens the vault with password. A wrong password costs a second, which together with
// the key derivation keeps guessing slow.
func (v *Vault) Unlock(password string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key != nil {
		return nil
	}
	b, err := os.ReadFile(v.path)
	if err != nil {
		return errors.New("No password has been set yet.")
	}
	var rec vaultRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.V != 1 || rec.Iterations < 1 || len(rec.Salt) == 0 {
		return errors.New("The encrypted secret file can't be read. Start once with --reset-secret, then enter the client secret again.")
	}
	key, err := deriveKey(password, rec.Salt, rec.Iterations)
	if err != nil {
		return err
	}
	secrets, err := openRecord(key, rec)
	if err != nil {
		time.Sleep(time.Second)
		return errVaultPassword
	}
	v.key, v.salt, v.iters, v.secrets = key, rec.Salt, rec.Iterations, secrets
	return nil
}

// ChangePassword re-encrypts the secrets under a key made from next.
func (v *Vault) ChangePassword(current, next string) error {
	if err := v.check(current); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.rekeyLocked(next, v.secrets)
}

// check verifies password against the file, whether or not the vault is already open.
func (v *Vault) check(password string) error {
	if err := v.Unlock(password); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	key, err := deriveKey(password, v.salt, v.iters)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(key, v.key) != 1 {
		time.Sleep(time.Second)
		return errVaultPassword
	}
	return nil
}

// Get returns a secret, or "" when it is not set or the vault is locked.
func (v *Vault) Get(name string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.secrets[name]
}

// Set stores a secret. An empty value removes it.
func (v *Vault) Set(name, value string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return errVaultLocked
	}
	old, had := v.secrets[name]
	if value == "" {
		delete(v.secrets, name)
	} else {
		v.secrets[name] = value
	}
	if err := v.saveLocked(); err != nil {
		if had {
			v.secrets[name] = old
		} else {
			delete(v.secrets, name)
		}
		return err
	}
	return nil
}

// Reset deletes the vault. Used when the password is lost: the secret has to be entered again.
func (v *Vault) Reset() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.key, v.salt, v.secrets = nil, nil, nil
	if err := os.Remove(v.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (v *Vault) saveLocked() error {
	if !v.persist {
		return nil
	}
	block, err := aes.NewCipher(v.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	plain, err := json.Marshal(v.secrets)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(vaultRecord{V: 1, Cipher: "aes-256-gcm", KDF: "pbkdf2-hmac-sha256",
		Iterations: v.iters, Salt: v.salt, Nonce: nonce, Data: gcm.Seal(nil, nonce, plain, vaultAAD)}, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(v.path, b)
}

func openRecord(key []byte, rec vaultRecord) (map[string]string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(rec.Nonce) != gcm.NonceSize() {
		return nil, errVaultPassword
	}
	plain, err := gcm.Open(nil, rec.Nonce, rec.Data, vaultAAD)
	if err != nil {
		return nil, err
	}
	secrets := map[string]string{}
	if err := json.Unmarshal(plain, &secrets); err != nil {
		return nil, err
	}
	return secrets, nil
}
