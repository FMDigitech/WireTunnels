// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package store

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"sync"

	"github.com/ncruces/go-sqlite3/vfs"
	"github.com/ncruces/go-sqlite3/vfs/adiantum"
	adiantumcipher "lukechampine.com/adiantum"
	"lukechampine.com/adiantum/hbsh"

	"wtd/internal/secrets"
)

// The store is encrypted with the "adiantum" construction from ncruces/go-sqlite3, wrapped in a
// VFS of our own so that the key never appears in a connection string, a URI parameter or a
// PRAGMA (all of which are plain Go strings that can end up in errors or logs).
//
// Each opened store registers a handle: a random, non-secret token placed in the URI as
// `textkey`. The VFS maps the handle back to the key held in memory. Any other textkey is
// rejected, so a store can never be opened with a key typed into a URI by mistake.

const vfsName = "wtd-adiantum"

var registerOnce sync.Once

type keyring struct {
	mu   sync.Mutex
	keys map[string]secrets.Secret
}

var ring = &keyring{keys: map[string]secrets.Secret{}}

func registerVFS() {
	registerOnce.Do(func() {
		vfs.Register(vfsName, adiantum.Wrap(vfs.Find(""), ring))
	})
}

// add stores a copy of the key under a new handle.
func (r *keyring) add(k secrets.Secret) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	h := "wtd-handle-" + hex.EncodeToString(b)
	r.mu.Lock()
	r.keys[h] = k.Clone()
	r.mu.Unlock()
	return h
}

func (r *keyring) remove(h string) {
	r.mu.Lock()
	if k, ok := r.keys[h]; ok {
		k.Zero()
		delete(r.keys, h)
	}
	r.mu.Unlock()
}

// KDF implements adiantum.HBSHCreator. An empty secret asks for a random key (temporary files).
// A known handle returns a copy of its key. Anything else returns nil and the open fails.
func (r *keyring) KDF(handle string) []byte {
	if handle == "" {
		k := make([]byte, secrets.KeyLength)
		if _, err := rand.Read(k); err != nil {
			panic(err)
		}
		return k
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for h, k := range r.keys {
		if subtle.ConstantTimeCompare([]byte(h), []byte(handle)) == 1 {
			c := make([]byte, k.Len())
			copy(c, k.Bytes())
			return c
		}
	}
	return nil
}

// HBSH implements adiantum.HBSHCreator with the default Adiantum construction.
// The cipher keeps a reference to key and uses it for every block, so key must not be zeroed
// here: KDF already hands over a private copy that the cipher owns from now on.
func (r *keyring) HBSH(key []byte) *hbsh.HBSH {
	if len(key) != secrets.KeyLength {
		return nil
	}
	return adiantumcipher.New(key)
}
