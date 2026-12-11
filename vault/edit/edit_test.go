package edit

import (
  "testing"
  "slices"
  "time"
  "github.com/jarmo/secrets/secret"
)

func TestExecute(t *testing.T) {
  secret1 := secret.New("name-1", "value-1")
  secret2 := secret.New("name-2", "value-2")
  secret3 := secret.New("name-3", "value-3")
  secret2.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
  secret2.UpdatedAt = secret2.CreatedAt.Add(time.Hour)
  secrets := [...]secret.Secret{secret1, secret2, secret3}

  editedSecret, newSecrets := Execute(secrets[:], 1, "new-secret-name", "new-secret-value")
  expectedEditedSecret := secret.Secret{Id: secret2.Id, Name: "new-secret-name", Value: "new-secret-value", CreatedAt: secret2.CreatedAt, UpdatedAt: editedSecret.UpdatedAt}
  if !editedSecret.UpdatedAt.After(secret2.UpdatedAt) {
    t.Fatalf("Expected updatedAt after %s, but got %s", secret2.UpdatedAt, editedSecret.UpdatedAt)
  }

  if editedSecret != expectedEditedSecret {
    t.Fatalf("Expected %#v to be edited, but was %#v", expectedEditedSecret, editedSecret)
  }

  expectedNewSecrets := [...]secret.Secret{secret1, expectedEditedSecret, secret3}

  if !slices.Equal(newSecrets, expectedNewSecrets[:]) {
    t.Fatalf("Expected new secrets to be:\n%#v\nBut got:\n%#v", expectedNewSecrets[:], newSecrets)
  }
}

func TestLegacyEditAndUnchangedSave(t *testing.T) {
  legacy := secret.Secret{Name: "name", Value: "value"}
  entries := []secret.Secret{legacy}
  unchanged, _ := Execute(entries, 0, legacy.Name, legacy.Value)
  if unchanged != legacy || entries[0] != legacy {
    t.Fatalf("Expected unchanged legacy secret %#v, but got return value %#v and stored value %#v", legacy, unchanged, entries[0])
  }
  edited, _ := Execute(entries, 0, legacy.Name, "new value")
  if edited.Id != legacy.Id || edited.CreatedAt.IsZero() || edited.CreatedAt != edited.UpdatedAt || edited.CreatedAt.Location() != time.UTC {
    t.Fatalf("Expected unchanged ID %s and matching non-zero UTC timestamps, but got %#v", legacy.Id, edited)
  }
  unchanged, _ = Execute(entries, 0, edited.Name, edited.Value)
  if unchanged != edited || entries[0] != edited {
    t.Fatalf("Expected unchanged secret %#v, but got return value %#v and stored value %#v", edited, unchanged, entries[0])
  }
}
