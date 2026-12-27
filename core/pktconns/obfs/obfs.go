package obfs

import (
	"crypto/sha256"
	"math/rand"
	"sync"
	"time"
)

type Obfuscator interface {
	Deobfuscate(in, out []byte) int
	Obfuscate(in, out []byte) int
}

const xpSaltLen = 16

// XPlusObfuscator obfuscates payload using one-time keys generated from hashing a pre-shared key and random salt.
// Packet format: [salt][obfuscated payload]
type XPlusObfuscator struct {
	Key     []byte
	RandSrc *rand.Rand

	lk sync.Mutex
}

func NewXPlusObfuscator(key []byte) *XPlusObfuscator {
	// Limit capacity to length so concurrent append(x.Key, salt...) calls
	// never mutate a shared backing array.
	return &XPlusObfuscator{
		Key:     key[:len(key):len(key)],
		RandSrc: rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (x *XPlusObfuscator) Overhead() int {
	return xpSaltLen
}

func (x *XPlusObfuscator) Deobfuscate(in, out []byte) int {
	outLen := len(in) - xpSaltLen
	if outLen <= 0 || len(out) < outLen {
		return 0
	}
	buf := make([]byte, len(x.Key)+xpSaltLen)
	copy(buf, x.Key)
	copy(buf[len(x.Key):], in[:xpSaltLen])
	key := sha256.Sum256(buf)
	for i, c := range in[xpSaltLen:] {
		out[i] = c ^ key[i%sha256.Size]
	}
	return outLen
}

func (x *XPlusObfuscator) Obfuscate(in, out []byte) int {
	outLen := len(in) + xpSaltLen
	if len(out) < outLen {
		return 0
	}
	x.lk.Lock()
	_, _ = x.RandSrc.Read(out[:xpSaltLen])
	x.lk.Unlock()
	buf := make([]byte, len(x.Key)+xpSaltLen)
	copy(buf, x.Key)
	copy(buf[len(x.Key):], out[:xpSaltLen])
	key := sha256.Sum256(buf)
	for i, c := range in {
		out[i+xpSaltLen] = c ^ key[i%sha256.Size]
	}
	return outLen
}
