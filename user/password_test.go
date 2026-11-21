package user

import (
	"bytes"
	"testing"
)

func TestValidatePasswordLength(t *testing.T) {
	for _, test := range []struct {
		length int
		valid  bool
	}{
		{0, false},
		{11, false},
		{12, true},
		{1024, true},
		{1025, false},
	} {
		err := ValidatePassword(bytes.Repeat([]byte("x"), test.length))
		if (err == nil) != test.valid {
			t.Errorf("Password length %d: expected valid %t, got %v", test.length, test.valid, err)
		}
	}
}

func TestNewUserEnforcesPasswordPolicy(t *testing.T) {
	for _, size := range []int{0, 11, 1025} {
		if _, err := New("alice", bytes.Repeat([]byte("x"), size)); err == nil {
			t.Fatalf("User was registered with %d-byte password", size)
		}
	}
}
