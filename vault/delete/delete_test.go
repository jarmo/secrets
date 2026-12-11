package delete

import (
  "testing"
  "slices"
  "github.com/jarmo/secrets/secret"
)

func TestExecute(t *testing.T) {
  secret1 := secret.New("name-1", "value-1")
  secret2 := secret.New("name-2", "value-2")
  secret3 := secret.New("name-3", "value-3")
  secrets := [...]secret.Secret{secret1, secret2, secret3}

  deletedSecret, newSecrets := Execute(secrets[:], 1)

  if deletedSecret != secret2 {
    t.Fatalf("Expected %#v to be deleted, but was %#v", secret2, deletedSecret)
  }

  expectedNewSecrets := [...]secret.Secret{secret1, secret3}

  if !slices.Equal(newSecrets, expectedNewSecrets[:]) {
    t.Fatalf("Expected new secrets to be:\n%#v\nBut got:\n%#v", expectedNewSecrets[:], newSecrets)
  }
}
