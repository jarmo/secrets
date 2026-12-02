package user

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestValidateUsername(t *testing.T) {
	for _, name := range []string{"a", "0", "Alice", "A.B_C-D", "a.b_c-d", "a.pending.test", strings.Repeat("a", 64)} {
		if err := ValidateUsername(name); err != nil {
			t.Fatalf("Rejected %q: %v", name, err)
		}
	}
	for _, name := range []string{"", ".alice", "alice.pending", "ALICE.PENDING", "-alice", "K", "../alice", "a/b", "a\\b", "a\n", "ä", strings.Repeat("a", 65)} {
		if err := ValidateUsername(name); err == nil {
			t.Fatalf("Accepted %q", name)
		}
	}
}

func TestAccountDiscovery(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	for _, name := range []string{"zeta", "a-b", "a", "a.b"} {
		if err := Register(directory, name, []byte("unique-password")); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"waiting", "another"} {
		if _, _, err := CreatePending(directory, name); err != nil {
			t.Fatal(err)
		}
	}
	expired, err := loadPending(directory, "another")
	if err != nil {
		t.Fatal(err)
	}
	expired.ExpiresAt = time.Now().Add(-time.Hour)
	data, err := json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pendingUserPath(directory, "another"), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, filename := range []string{"notes.txt", "bad.pending.json"} {
		if err := os.WriteFile(filepath.Join(directory, filename), []byte("bad"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(pendingUserPath(directory, "waiting"), pendingUserPath(directory, "linked")); err != nil {
		t.Fatal(err)
	}
	if names, err := ListPending(directory); err != nil || !reflect.DeepEqual(names, []string{"another", "waiting"}) {
		t.Fatalf("Unexpected pending names: %v, %v", names, err)
	}
	want := []string{"a", "a-b", "a.b", "zeta"}
	if names, err := List(directory); err != nil || !reflect.DeepEqual(names, want) {
		t.Fatalf("Unexpected active names: %v, %v", names, err)
	}
	accounts, err := LoadAll(directory)
	if err != nil || len(accounts) != len(want) {
		t.Fatalf("Unexpected records: %d, %v", len(accounts), err)
	}
	for i, account := range accounts {
		if account.Username != want[i] || account.Validate() != nil {
			t.Fatalf("Unexpected account at index %d", i)
		}
	}
	for _, tc := range []struct {
		name  string
		setup func(string) error
	}{
		{"corrupt.json", func(path string) error { return os.WriteFile(path, []byte("bad"), 0600) }},
		{"linked.json", func(path string) error { return os.Symlink(userPath(directory, "a"), path) }},
		{"Bad.json", func(path string) error { return os.WriteFile(path, []byte("bad"), 0600) }},
		{"wrong.json", func(path string) error {
			data, err := os.ReadFile(userPath(directory, "a"))
			if err != nil {
				return err
			}
			return os.WriteFile(path, data, 0600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(directory, tc.name)
			if err := tc.setup(path); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(path)
			if names, err := List(directory); err != nil || !reflect.DeepEqual(names, want) {
				t.Fatalf("Unexpected tolerant discovery: %v, %v", names, err)
			}
			if accounts, issues, err := ScanAccounts(directory); err != nil || len(accounts) != len(want) || len(issues) != 1 || issues[0].Filename != tc.name {
				t.Fatalf("Unexpected scan: %d %+v %v", len(accounts), issues, err)
			}
			if records, err := LoadAll(directory); err == nil || records != nil {
				t.Fatal("Strict discovery accepted an invalid account")
			}
		})
	}
}

func TestDiscoveryDirectory(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if records, err := LoadAll(directory); err != nil || len(records) != 0 {
		t.Fatalf("Missing directory: %d, %v", len(records), err)
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	for _, list := range []func(string) ([]string, error){List, ListPending} {
		if _, err := list(directory); err == nil {
			t.Fatal("Unsafe directory accepted")
		}
	}
	if _, err := LoadAll(directory); err == nil {
		t.Fatal("Unsafe directory accepted by strict discovery")
	}
}

func TestReservedPendingUsernameCannotBeCreated(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	password := []byte("valid test password")
	if _, _, err := CreatePending(directory, "Alice.PENDING"); err == nil {
		t.Fatal("Reserved pending username accepted")
	}
	if err := Register(directory, "ALICE.Pending", password); err == nil {
		t.Fatal("Reserved account username accepted")
	}
	if _, _, err := CreatePending(directory, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(directory, "alice.pending"); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("Missing migration error: %v", err)
	}
}
