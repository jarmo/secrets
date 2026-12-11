package list

import (
  "testing"
  "slices"
  "github.com/jarmo/secrets/secret"
)

func TestExecute_WithNameFilter(t *testing.T) {
  secret1 := secret.New("foo", "goo")
  secret2 := secret.New("Baz", "boo")
  secret3 := secret.New("bar", "brr")
  secrets := [...]secret.Secret{secret1, secret2, secret3}

  listedSecrets := Execute(secrets[:], "ba")

  expectedListedSecrets := [...]secret.Secret{secret3, secret2}

  if !slices.Equal(listedSecrets, expectedListedSecrets[:]) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets[:], listedSecrets)
  }
}

func TestExecute_WithValueFilter(t *testing.T) {
  secret1 := secret.New("foo", "goo")
  secret2 := secret.New("Baz", "boo")
  secret3 := secret.New("bar", "brr")
  secrets := [...]secret.Secret{secret1, secret2, secret3}

  listedSecrets := Execute(secrets[:], "boo")

  expectedListedSecrets := [...]secret.Secret{secret2}

  if !slices.Equal(listedSecrets, expectedListedSecrets[:]) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets[:], listedSecrets)
  }
}

func TestExecute_WithIdFilter(t *testing.T) {
  secret1 := secret.New("foo", "goo")
  secret2 := secret.New("Baz", "boo")
  secret3 := secret.New("bar", "brr")
  secrets := [...]secret.Secret{secret1, secret2, secret3}

  listedSecrets := Execute(secrets[:], secret3.Id.String())

  expectedListedSecrets := [...]secret.Secret{secret3}

  if !slices.Equal(listedSecrets, expectedListedSecrets[:]) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets[:], listedSecrets)
  }
}

func TestExecute_WithoutAnyFilter(t *testing.T) {
  secret1 := secret.New("foo", "goo")
  secret2 := secret.New("Baz", "boo")
  secret3 := secret.New("bar", "brr")
  secrets := [...]secret.Secret{secret1, secret2, secret3}

  listedSecrets := Execute(secrets[:], "")

  expectedListedSecrets := [...]secret.Secret{secret3, secret2, secret1}

  if !slices.Equal(listedSecrets, expectedListedSecrets[:]) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets[:], listedSecrets)
  }
}
