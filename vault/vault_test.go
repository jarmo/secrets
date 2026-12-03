package vault

import (
  "testing"
  "fmt"
  "github.com/google/uuid"
  "github.com/jarmo/secrets/secret"
)

func TestList(t *testing.T) {
  entries := initialSecrets()

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := `[
[0da52a01-302d-4e2f-8200-a4d4226699af]
secret-1-name
secret-1-value 
[2b57a54a-c70b-4a81-87db-7839d16f0176]
secret-2-name
secret-2-value 
[1f947c00-211c-4216-865e-1ca1fcbce693]
secret-3-name
secret-3-value]`

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %s, but got %s", expectedListedSecrets, listedSecrets))
  }
}

func TestList_WithFilter(t *testing.T) {
  entries := initialSecrets()

  filter := "secret-2"
  listedSecrets := List(entries, filter)

  expectedListedSecrets := `[
[2b57a54a-c70b-4a81-87db-7839d16f0176]
secret-2-name
secret-2-value]`

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %s, but got %s", expectedListedSecrets, listedSecrets))
  }
}

func TestAdd(t *testing.T) {
  entries := initialSecrets()

  addedSecret, newSecrets := Add(entries, "secret-4-name", "secret-4-value")
  entries = newSecrets

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := fmt.Sprintf(`[
[0da52a01-302d-4e2f-8200-a4d4226699af]
secret-1-name
secret-1-value 
[2b57a54a-c70b-4a81-87db-7839d16f0176]
secret-2-name
secret-2-value 
[1f947c00-211c-4216-865e-1ca1fcbce693]
secret-3-name
secret-3-value 
[%s]
secret-4-name
secret-4-value]`, addedSecret.Id)

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %v, but got %v", expectedListedSecrets, listedSecrets))
  }
}

func TestDelete(t *testing.T) {
  entries := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-c70b-4a81-87db-7839d16f0176")
  if deletedSecret, newSecrets, err := Delete(entries, id); err != nil {
    t.Fatal(err)
  } else {
    expectedDeletedSecret := secret.Secret{Id: id, Name: "secret-2-name", Value: "secret-2-value"}
    if fmt.Sprintf("%v", expectedDeletedSecret) != fmt.Sprintf("%v", deletedSecret) {
      t.Fatal(fmt.Sprintf("Expected deleted secret to be %s, but got %s", expectedDeletedSecret, deletedSecret))
    }
    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := `[
[0da52a01-302d-4e2f-8200-a4d4226699af]
secret-1-name
secret-1-value 
[1f947c00-211c-4216-865e-1ca1fcbce693]
secret-3-name
secret-3-value]`

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %v, but got %v", expectedListedSecrets, listedSecrets))
  }
}

func TestDelete_NonExistingId(t *testing.T) {
  entries := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-0000-0000-87db-7839d16f0176")
  expectedError := "Secret by specified id not found!"
  if deletedSecret, newSecrets, err := Delete(entries, id); err.Error() != expectedError {
    t.Fatalf("Expected to return an error %s, but got %s", expectedError, err.Error())
  } else if deletedSecret != nil {
    t.Fatal(fmt.Sprintf("Expected not to return any deleted secrets, but got: %v", deletedSecret))
  } else {
    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := `[
[0da52a01-302d-4e2f-8200-a4d4226699af]
secret-1-name
secret-1-value 
[2b57a54a-c70b-4a81-87db-7839d16f0176]
secret-2-name
secret-2-value 
[1f947c00-211c-4216-865e-1ca1fcbce693]
secret-3-name
secret-3-value]`

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %v, but got %v", expectedListedSecrets, listedSecrets))
  }
}

func TestEdit(t *testing.T) {
  entries := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-c70b-4a81-87db-7839d16f0176")
  if editedSecret, newSecrets, err := Edit(entries, id, "secret-2-new-name", "secret-2-new-value"); err != nil {
    t.Fatal(err)
  } else {
    expectedEditedSecret := secret.Secret{Id: id, Name: "secret-2-new-name", Value: "secret-2-new-value"}
    if fmt.Sprintf("%v", expectedEditedSecret) != fmt.Sprintf("%v", editedSecret) {
      t.Fatal(fmt.Sprintf("Expected edited secret to be %s, but got %s", expectedEditedSecret, editedSecret))
    }

    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := `[
[0da52a01-302d-4e2f-8200-a4d4226699af]
secret-1-name
secret-1-value 
[2b57a54a-c70b-4a81-87db-7839d16f0176]
secret-2-new-name
secret-2-new-value 
[1f947c00-211c-4216-865e-1ca1fcbce693]
secret-3-name
secret-3-value]`

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %v, but got %v", expectedListedSecrets, listedSecrets))
  }
}

func TestEdit_NonExistingId(t *testing.T) {
  entries := initialSecrets()

  id, _ := uuid.Parse("2b57a54a-0000-0000-87db-7839d16f0176")
  expectedError := "Secret by specified id not found!"
  if editedSecret, newSecrets, err := Edit(entries, id, "secret-2-new-name", "secret-2-new-value"); err.Error() != expectedError {
    t.Fatalf("Expected to return an error %s, but got %s", expectedError, err.Error())
  } else if editedSecret != nil {
    t.Fatal(fmt.Sprintf("Expected not to return any edited secrets, but got: %v", editedSecret))
  } else {
    entries = newSecrets
  }

  filter := ""
  listedSecrets := List(entries, filter)

  expectedListedSecrets := `[
[0da52a01-302d-4e2f-8200-a4d4226699af]
secret-1-name
secret-1-value 
[2b57a54a-c70b-4a81-87db-7839d16f0176]
secret-2-name
secret-2-value 
[1f947c00-211c-4216-865e-1ca1fcbce693]
secret-3-name
secret-3-value]`

  if fmt.Sprintf("%v", listedSecrets) != fmt.Sprintf("%v", expectedListedSecrets) {
    t.Fatal(fmt.Sprintf("Expected listed secrets to be %v, but got %v", expectedListedSecrets, listedSecrets))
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
