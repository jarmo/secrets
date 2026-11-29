package user

import (
	"bytes"
	"errors"
	"strings"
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

func TestValidatePasswordConfirmation(t *testing.T) {
	for _, test := range []struct {
		name, password, confirmation string
		want                         error
	}{
		{"mismatch", "valid-password", "other-password", ErrPasswordMismatch},
		{"mismatch before length", "short", "other", ErrPasswordMismatch},
		{"empty", "", "", ErrInvalidPasswordLength},
		{"short", "short", "short", ErrInvalidPasswordLength},
		{"minimum", "123456789012", "123456789012", nil},
		{"UTF-8 byte length", "ääääää", "ääääää", nil},
		{"maximum", strings.Repeat("x", 1024), strings.Repeat("x", 1024), nil},
		{"oversized", strings.Repeat("x", 1025), strings.Repeat("x", 1025), ErrInvalidPasswordLength},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidatePasswordConfirmation([]byte(test.password), []byte(test.confirmation)); !errors.Is(err, test.want) {
				t.Fatalf("Expected %v, got %v", test.want, err)
			}
		})
	}
}

func TestValidatePasswordChange(t *testing.T) {
	for _, test := range []struct {
		name, current, password, confirmation string
		want                                  error
	}{
		{"length before mismatch", "old-password", "short", "other", ErrInvalidPasswordLength},
		{"mismatch", "old-password", "new-password", "other-password", ErrPasswordMismatch},
		{"mismatch before unchanged", "old-password", "old-password", "other-password", ErrPasswordMismatch},
		{"unchanged", "old-password", "old-password", "old-password", ErrPasswordUnchanged},
		{"valid", "old-password", "new-password", "new-password", nil},
		{"different bytes", "old-password", "old-password ", "old-password ", nil},
		{"current authentication is separate", "wrong", "new-password", "new-password", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidatePasswordChange([]byte(test.current), []byte(test.password), []byte(test.confirmation)); !errors.Is(err, test.want) {
				t.Fatalf("Expected %v, got %v", test.want, err)
			}
		})
	}
}
