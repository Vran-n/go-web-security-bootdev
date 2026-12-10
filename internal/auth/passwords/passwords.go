package passwords

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const MaxLength = 128

const (
	memory  = 19 * 1024
	time    = 2
	threads = 1
	keyLen  = 32
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", errors.New("unable to generate random bytes")
	}
	bytepassword := bytes.NewBufferString(password).Bytes()
	derivedKey := argon2.IDKey(bytepassword, salt, time, memory, threads, keyLen)

	encoded := encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   memory,
		iterations:  time,
		parallelism: threads,
		salt:        salt,
		derivedKey:  derivedKey,
	})
	return encoded, nil
}

func Verify(password, encodedHash string) bool {
	isLegacyVerified := func() bool {
		if utf8.RuneCountInString(password) > MaxLength {
			return false
		}
		expectedHash, ok := decodeLegacyHash(encodedHash)
		if !ok {
			return false
		}
		candidateHash := sha256.Sum256([]byte(password))
		if subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 0 {
			return false
		}
		return true
	}()
	isVerified := func() bool {
		argon2idhash, ok := parseArgon2idHash(encodedHash)
		if !ok {
			return false
		}
		if argon2idhash.version != argon2.Version {
			return false
		}
		bytepassword := bytes.NewBufferString(password).Bytes()
		expectedDerivedKey := argon2.IDKey(
			bytepassword,
			argon2idhash.salt,
			argon2idhash.iterations,
			argon2idhash.memoryKiB,
			argon2idhash.parallelism,
			keyLen,
		)
		if subtle.ConstantTimeCompare(expectedDerivedKey, argon2idhash.derivedKey) == 0 {
			return false
		}
		return true
	}()
	return isLegacyVerified || isVerified
}

func NeedsRehash(encodedHash string) bool {
	_, ok := decodeLegacyHash(encodedHash)
	if ok {
		return true
	}
	argon2idhash, ok := parseArgon2idHash(encodedHash)
	if !ok {
		return true
	}
	if argon2idhash.version != argon2.Version ||
		argon2idhash.memoryKiB != memory ||
		argon2idhash.iterations != time ||
		argon2idhash.parallelism != threads ||
		len(argon2idhash.derivedKey) != keyLen {
		return true
	}
	return false
}
