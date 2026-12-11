package add

import (
  "testing"
  "slices"
  "github.com/jarmo/secrets/secret"
)

func TestExecute(t *testing.T) {
  secret1 := secret.New("name-1", "value-1")
  secret2 := secret.New("name-2", "value-2")
  secrets := [...]secret.Secret{secret1, secret2}

  addedSecret, newSecrets := Execute(secrets[:], "new-secret-name", "new-secret-value")
  expectedAddedSecret := secret.Secret{Id: addedSecret.Id, Name: "new-secret-name", Value: "new-secret-value", CreatedAt: addedSecret.CreatedAt, UpdatedAt: addedSecret.UpdatedAt}
  if addedSecret.CreatedAt.IsZero() || addedSecret.CreatedAt != addedSecret.UpdatedAt {
    t.Fatalf("Expected non-zero matching creation and update timestamps, but got createdAt=%s, updatedAt=%s", addedSecret.CreatedAt, addedSecret.UpdatedAt)
  }

  if addedSecret != expectedAddedSecret {
    t.Fatalf("Expected %#v to be added, but was %#v", expectedAddedSecret, addedSecret)
  }

  expectedNewSecrets := [...]secret.Secret{secret1, secret2, addedSecret}

  if !slices.Equal(newSecrets, expectedNewSecrets[:]) {
    t.Fatalf("Expected new secrets to be:\n%#v\nBut got:\n%#v", expectedNewSecrets[:], newSecrets)
  }
}
