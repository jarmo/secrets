package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testPolicy() ReadPolicy {
	return ReadPolicy{
		MaxSize:       4,
		AllowedMode:   0777,
		InvalidFile:   errors.New("invalid file"),
		OversizedFile: errors.New("oversized file"),
		ChangedFile:   errors.New("changed file"),
		OversizedRead: errors.New("oversized read"),
	}
}

func writeTestFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestReadPolicy(t *testing.T) {
	policy := testPolicy()
	directory := t.TempDir()
	path := filepath.Join(directory, "record")
	if _, err := policy.Read(path); !os.IsNotExist(err) {
		t.Fatalf("Missing file error was not preserved: %v", err)
	}
	writeTestFile(t, path, "1234")
	if data, err := policy.Read(path); err != nil || string(data) != "1234" {
		t.Fatalf("File at limit was rejected: %q %v", data, err)
	}
	writeTestFile(t, path, "12345")
	if _, err := policy.Read(path); err != policy.OversizedFile {
		t.Fatalf("Oversized file: %v", err)
	}
	if _, err := policy.Read(directory); err != policy.InvalidFile {
		t.Fatalf("Directory: %v", err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err == nil {
		if _, err := policy.Read(link); err != policy.InvalidFile {
			t.Fatalf("Symlink: %v", err)
		}
	} else {
		t.Logf("Symlink check unavailable: %v", err)
	}
	if runtime.GOOS != "windows" {
		policy.AllowedMode = 0600
		writeTestFile(t, path, "1234")
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
		if _, err := policy.Read(path); err != policy.InvalidFile {
			t.Fatalf("Disallowed permissions: %v", err)
		}
		policy.AllowedMode = 0660
		if _, err := policy.Read(path); err != nil {
			t.Fatalf("Allowed group permissions: %v", err)
		}
	}
}

func TestReadDetectsChangedFile(t *testing.T) {
	policy := testPolicy()
	directory := t.TempDir()
	path := filepath.Join(directory, "record")
	writeTestFile(t, path, "old")
	before, err := policy.Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the original inode alive so it cannot be reused for the replacement.
	if err := os.Rename(path, filepath.Join(directory, "old")); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, "new")
	if data, err := policy.readInspected(path, before); data != nil || err != policy.ChangedFile {
		t.Fatalf("Replacement was not rejected: %q %v", data, err)
	}
	before, err = policy.Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, path, "12345")
	if _, err := policy.readInspected(path, before); err != policy.ChangedFile {
		t.Fatalf("Growth before opening was not rejected: %v", err)
	}
}

func TestReadDetectsChangedPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits required")
	}
	policy := testPolicy()
	policy.AllowedMode = 0600
	path := filepath.Join(t.TempDir(), "record")
	writeTestFile(t, path, "1234")
	before, err := policy.Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if data, err := policy.readInspected(path, before); data != nil || err != policy.ChangedFile {
		t.Fatalf("Unsafe permissions after inspection: %q %v", data, err)
	}
}

func TestBoundedRead(t *testing.T) {
	policy := testPolicy()
	reader := strings.NewReader("123456789")
	if data, err := policy.readBounded(reader); data != nil || err != policy.OversizedRead {
		t.Fatalf("Oversized read: %q %v", data, err)
	}
	if reader.Len() != 4 {
		t.Fatalf("Read beyond the size limit plus one: %d bytes remain", reader.Len())
	}
}

func TestExclusiveCreation(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "record")
	if err := WriteExclusive(path, []byte("original"), 0660, true); err != nil {
		t.Fatal(err)
	}
	if err := WriteExclusive(path, []byte("replacement"), 0600, false); !os.IsExist(err) {
		t.Fatalf("Existing file error: %v", err)
	}
	link := filepath.Join(directory, "link")
	if err := os.Symlink(path, link); err == nil {
		if err := WriteExclusive(link, []byte("replacement"), 0600, false); !os.IsExist(err) {
			t.Fatalf("Existing symlink error: %v", err)
		}
	} else {
		t.Logf("Symlink check unavailable: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
		t.Fatalf("Existing file changed: %q %v", data, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0660 {
			t.Fatalf("Exact file mode not preserved: %v %v", info, err)
		}
	}
}

func TestReplace(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "record")
	writeTestFile(t, path, "old")
	var old *os.File
	if runtime.GOOS != "windows" {
		var err error
		old, err = os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer old.Close()
	}
	if err := Replace(path, []byte("new"), 0640, ".temporary-*"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
		t.Fatalf("Replacement content: %q %v", data, err)
	}
	if old != nil {
		data := make([]byte, 3)
		if _, err := old.Read(data); err != nil || string(data) != "old" {
			t.Fatalf("Original open file was modified: %q %v", data, err)
		}
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0640 {
			t.Fatalf("Replacement mode: %v %v", info, err)
		}
	}
	// Force a rename failure in the same directory, then check cleanup.
	blocked := filepath.Join(directory, "blocked")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if err := Replace(blocked, []byte("cannot replace directory"), 0600, ".temporary-*"); err == nil {
		t.Fatal("Unexpected success replacing a directory")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("Temporary file leaked: %v", entries)
	}
}
