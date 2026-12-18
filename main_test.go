// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func Test(t *testing.T) {}

func TestAddPreservesKeychainRecords(t *testing.T) {
	const existing = "existing 6 JBSWY3DP"
	const added = "added 6 MZXW6YTB\n"
	tests := []struct {
		name   string
		before string
		want   string
	}{
		{"missing final newline", existing, existing + "\n" + added},
		{"final newline present", existing + "\n", existing + "\n" + added},
		{"empty file", "", added},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			keychainPath := filepath.Join(dir, ".2fa")
			if err := os.WriteFile(keychainPath, []byte(tt.before), 0600); err != nil {
				t.Fatal(err)
			}
			inputPath := filepath.Join(dir, "stdin")
			if err := os.WriteFile(inputPath, []byte("MZXW6YTB\n"), 0600); err != nil {
				t.Fatal(err)
			}
			input, err := os.Open(inputPath)
			if err != nil {
				t.Fatal(err)
			}
			originalStdin := os.Stdin
			t.Cleanup(func() {
				os.Stdin = originalStdin
				input.Close()
			})
			os.Stdin = input

			readKeychain(keychainPath).add("added")

			keychain := readKeychain(keychainPath)
			if got := string(keychain.data); got != tt.want {
				t.Errorf("keychain = %q, want %q", got, tt.want)
			}
			if _, ok := keychain.keys["added"]; !ok {
				t.Error("added key could not be loaded")
			}
			if tt.before != "" {
				if _, ok := keychain.keys["existing"]; !ok {
					t.Error("existing key could not be loaded")
				}
			}
		})
	}
}
