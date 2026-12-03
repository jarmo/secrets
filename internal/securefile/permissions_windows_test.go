package securefile

import (
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsDescriptorPolicy(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	owner := "O:" + user.User.Sid.String()
	private := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.User.Sid.String() + ")"
	for _, tc := range []struct {
		name, sddl             string
		account, configuration bool
	}{
		{"private", owner + private, true, true},
		{"public read", owner + private + "(A;;FR;;;WD)", false, true},
		{"public write", owner + private + "(A;;FW;;;WD)", false, false},
		{"public delete", owner + private + "(A;;SD;;;WD)", false, false},
		{"public change ACL", owner + private + "(A;;WD;;;WD)", false, false},
		{"public take ownership", owner + private + "(A;;WO;;;WD)", false, false},
		{"untrusted owner", "O:S-1-5-21-1-2-3-1234" + private, false, false},
		{"no DACL", owner, false, false},
		{"NULL DACL", owner + "D:NO_ACCESS_CONTROL", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatal(err)
			}
			if got := allowedDescriptor(sd, false, 0600); got != tc.account {
				t.Errorf("account ACL: got %v, want %v", got, tc.account)
			}
			if got := allowedDescriptor(sd, false, 0755); got != tc.configuration {
				t.Errorf("configuration ACL: got %v, want %v", got, tc.configuration)
			}
		})
	}
}

func TestWindowsReadDetectsChangedACL(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "users")
	if err := MakePrivateDirectory(directory); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "record")
	if err := WriteExclusivePrivate(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	policy.AllowedMode = 0600
	before, err := policy.Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + current.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := policy.readInspected(path, before); data != nil || !errors.Is(err, policy.ChangedFile) {
		t.Fatalf("ACL change was not rejected: %q, %v", data, err)
	}
}
