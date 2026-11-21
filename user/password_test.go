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
