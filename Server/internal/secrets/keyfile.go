// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package secrets

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// KeyLength is the length in bytes of the store encryption key.
const KeyLength = 32

// Errors returned by LoadKeyFile. Messages are meant to be shown to an administrator.
var (
	ErrKeyNotRegular  = errors.New("the key is not a regular file (or it is a symbolic link)")
	ErrKeyPermissions = errors.New("the key file permissions are too open: 0600 or stricter is required")
	ErrKeyOwner       = errors.New("the key file is not owned by the user running wtd")
	ErrKeyDir         = errors.New("the key directory is writable by others or owned by another user")
	ErrKeyLength      = errors.New("the key file does not have the expected length")
)

// GenerateKeyFile writes a new random key to path with mode 0600. It never overwrites an
// existing file.
func GenerateKeyFile(path string) error {
	k := make([]byte, KeyLength)
	defer Zero(k)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(k); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// ReplaceKeyFile writes key to path with mode 0600, replacing what is there in one step: the
// file is never seen half written. A symbolic link at path is replaced, not followed.
func ReplaceKeyFile(path string, key Secret) error {
	tmp := path + ".new"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(key.Bytes())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// LoadKeyFile reads the key after checking that:
//   - the directory is not writable by group or others and is owned by the process user or root;
//   - the file is a regular file, never a symbolic link;
//   - the permissions are 0600 or stricter;
//   - the owner is the process user;
//   - the length is exactly KeyLength.
//
// The file checks use the already open descriptor, so there is no window between check and read.
// This is the loader validated by the 2026-11-23 probe (Prove-wtd/chiave-cifratura).
func LoadKeyFile(path string) (Secret, error) {
	if err := checkKeyDir(filepath.Dir(path)); err != nil {
		return Secret{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return Secret{}, ErrKeyNotRegular
		}
		return Secret{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Secret{}, err
	}
	if !st.Mode().IsRegular() {
		return Secret{}, ErrKeyNotRegular
	}
	if p := st.Mode().Perm(); p&^0o600 != 0 {
		return Secret{}, fmt.Errorf("%w (found %#o)", ErrKeyPermissions, p)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != os.Geteuid() {
		return Secret{}, ErrKeyOwner
	}
	b := make([]byte, KeyLength+1)
	n, err := io.ReadFull(f, b)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		Zero(b)
		return Secret{}, err
	}
	if n != KeyLength {
		Zero(b)
		return Secret{}, ErrKeyLength
	}
	return NewSecret(b[:KeyLength]), nil
}

func checkKeyDir(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0o022 != 0 {
		return ErrKeyDir
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ErrKeyDir
	}
	if u := int(sys.Uid); u != os.Geteuid() && u != 0 {
		return ErrKeyDir
	}
	return nil
}
