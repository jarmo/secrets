package secret

import (
  "testing"
  "fmt"
  "encoding/json"
  "github.com/google/uuid"
)

func TestNew(t *testing.T) {
  result := New("secret-name", "secret-value")
  if result.Id.String() == "" {
    t.Fatal(fmt.Sprintf("Expected Id to be present: %v", result))
  }
  expectedSecret := Secret{result.Id, "secret-name", "secret-value"}

  if fmt.Sprintf("%v", result) != fmt.Sprintf("%v", expectedSecret) {
    t.Fatal(fmt.Sprintf("Expected secret to be '%v', but got '%v'", expectedSecret, result))
  }
}

func TestString(t *testing.T) {
  result := New("secret-name", "secret-value")
  expectedResult := fmt.Sprintf(`
[%s]
%s
%s`, result.Id, result.Name, result.Value)

  if expectedResult != result.String() {
    t.Fatal(fmt.Sprintf("Expected output to be '%s', but got '%s'", expectedResult, result))
  }
}

func TestNewUUIDVersionAndVariant(t *testing.T) {
  id := New("name", "value").Id
  if id.Version() != 4 || id.Variant() != uuid.RFC4122 || id == uuid.Nil {
    t.Fatalf("Expected random RFC 4122 UUIDv4, got %s", id)
  }
}

func TestLegacySecretJSON(t *testing.T) {
  // The previous UUID library serialized IDs as canonical lowercase strings.
  const original = `{"Id":"2b57a54a-c70b-4a81-87db-7839d16f0176","Name":"name","Value":"value"}`
  var result Secret
  if err := json.Unmarshal([]byte(original), &result); err != nil {
    t.Fatal(err)
  }
  if result.Id != uuid.MustParse("2b57a54a-c70b-4a81-87db-7839d16f0176") || result.Name != "name" || result.Value != "value" {
    t.Fatalf("Unexpected decoded secret: %+v", result)
  }
  encoded, err := json.Marshal(result)
  if err != nil || string(encoded) != original {
    t.Fatalf("Secret JSON changed: %s (%v)", encoded, err)
  }
}
