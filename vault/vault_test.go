package vault

import (
  "testing"
  "fmt"
  "slices"
  "github.com/google/uuid"
  "github.com/jarmo/secrets/secret"
)

func TestList(t *testing.T) {
  entries := initialSecrets()

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := initialSecrets()

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func TestList_WithFilter(t *testing.T) {
  entries := initialSecrets()

  filter := "secret-2"
  listedSecrets := List(entries, filter)

  expectedListedSecrets := initialSecrets()[1:2]

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func TestAdd(t *testing.T) {
  entries := initialSecrets()

  addedSecret, newSecrets := Add(entries, "secret-4-name", "secret-4-value")
  if addedSecret.Name != "secret-4-name" || addedSecret.Value != "secret-4-value" || addedSecret.CreatedAt.IsZero() || addedSecret.CreatedAt != addedSecret.UpdatedAt {
    t.Fatalf("Expected name %q, value %q and matching non-zero timestamps, but got %#v", "secret-4-name", "secret-4-value", addedSecret)
  }
  entries = newSecrets

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := append(initialSecrets(), addedSecret)

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func TestDelete(t *testing.T) {
  entries := initialSecrets()
  original := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-c70b-4a81-87db-7839d16f0176")
  if deletedSecret, newSecrets, err := Delete(entries, id); err != nil {
    t.Fatal(err)
  } else {
    expectedDeletedSecret := secret.Secret{Id: id, Name: "secret-2-name", Value: "secret-2-value"}
    if deletedSecret == nil || *deletedSecret != expectedDeletedSecret {
      t.Fatalf("Expected deleted secret to be %#v, but got %#v", expectedDeletedSecret, deletedSecret)
    }
    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := []secret.Secret{original[0], original[2]}

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func TestDelete_NonExistingId(t *testing.T) {
  entries := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-0000-0000-87db-7839d16f0176")
  expectedError := "Secret by specified id not found!"
  if deletedSecret, newSecrets, err := Delete(entries, id); err.Error() != expectedError {
    t.Fatalf("Expected to return an error %s, but got %s", expectedError, err.Error())
  } else if deletedSecret != nil {
    t.Fatalf("Expected not to return any deleted secrets, but got: %#v", deletedSecret)
  } else {
    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := initialSecrets()

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func TestEdit(t *testing.T) {
  entries := initialSecrets()
  original := initialSecrets()
  var expectedEditedSecret secret.Secret

  id, _ := uuid.Parse("2b57a54a-c70b-4a81-87db-7839d16f0176")
  if editedSecret, newSecrets, err := Edit(entries, id, "secret-2-new-name", "secret-2-new-value"); err != nil {
    t.Fatal(err)
  } else {
    if editedSecret == nil || editedSecret.CreatedAt.IsZero() || editedSecret.CreatedAt != editedSecret.UpdatedAt {
      t.Fatalf("Expected first edit to initialize matching non-zero timestamps, but got %#v", editedSecret)
    }
    expectedEditedSecret = secret.Secret{Id: id, Name: "secret-2-new-name", Value: "secret-2-new-value", CreatedAt: editedSecret.CreatedAt, UpdatedAt: editedSecret.UpdatedAt}
    if *editedSecret != expectedEditedSecret {
      t.Fatalf("Expected edited secret to be %#v, but got %#v", expectedEditedSecret, editedSecret)
    }

    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := []secret.Secret{original[0], expectedEditedSecret, original[2]}

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func TestEdit_NonExistingId(t *testing.T) {
  entries := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-0000-0000-87db-7839d16f0176")
  expectedError := "Secret by specified id not found!"
  if editedSecret, newSecrets, err := Edit(entries, id, "secret-2-new-name", "secret-2-new-value"); err.Error() != expectedError {
    t.Fatalf("Expected to return an error %s, but got %s", expectedError, err.Error())
  } else if editedSecret != nil {
    t.Fatalf("Expected not to return any edited secrets, but got: %#v", editedSecret)
  } else {
    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := initialSecrets()

  if !slices.Equal(listedSecrets, expectedListedSecrets) {
    t.Fatalf("Expected listed secrets to be:\n%#v\nBut got:\n%#v", expectedListedSecrets, listedSecrets)
  }
}

func initialSecrets() []secret.Secret {
  ids := []string{"0da52a01-302d-4e2f-8200-a4d4226699af", "2b57a54a-c70b-4a81-87db-7839d16f0176", "1f947c00-211c-4216-865e-1ca1fcbce693"}
  var entries []secret.Secret
  for i, raw := range ids {
    id, _ := uuid.Parse(raw)
    entries = append(entries, secret.Secret{Id: id, Name: fmt.Sprintf("secret-%d-name", i+1), Value: fmt.Sprintf("secret-%d-value", i+1)})
  }
  return entries
}
