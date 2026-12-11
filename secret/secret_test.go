package secret

import (
  "testing"
  "fmt"
  "encoding/json"
  "time"
  "github.com/google/uuid"
)

func TestNew(t *testing.T) {
  result := New("secret-name", "secret-value")
  if result.Id.String() == "" {
    t.Fatal(fmt.Sprintf("Expected Id to be present: %v", result))
  }
  if result.Name != "secret-name" || result.Value != "secret-value" {
    t.Fatal("Unexpected secret content")
  }
  if result.CreatedAt.IsZero() || result.CreatedAt != result.UpdatedAt || result.CreatedAt.Location() != time.UTC {
    t.Fatal("New secret must have identical UTC creation and modification timestamps")
  }
}

func TestString(t *testing.T) {
	previous := time.Local
	time.Local = time.FixedZone("test local", 2*60*60)
	t.Cleanup(func() { time.Local = previous })
	id := uuid.MustParse("2b57a54a-c70b-4a81-87db-7839d16f0176")
	created := time.Date(2026, 12, 9, 10, 3, 45, 0, time.UTC)
	updated := created.Add(25 * time.Hour)
	for _, tc := range []struct {
		name             string
		created, updated time.Time
		middle           string
	}{
		{"legacy", time.Time{}, time.Time{}, ""},
		{"created only", created, time.Time{}, "2026-12-09 12:03\n\n"},
		{"updated only", time.Time{}, updated, "2026-12-10 13:03\n\n"},
		{"prefer updated", created, updated, "2026-12-10 13:03\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := Secret{Id: id, Name: "name", Value: "value\nvalue", CreatedAt: tc.created, UpdatedAt: tc.updated}
			want := "\n[" + id.String() + "]\n" + tc.middle + "name\nvalue\nvalue"
			if got := entry.String(); got != want {
				t.Fatalf("Got %q, want %q", got, want)
			}
			if got := fmt.Sprint(entry); got != want {
				t.Fatalf("Stringer output = %q, want %q", got, want)
			}
		})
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

func TestTimestamp(t *testing.T) {
  created := time.Date(2026, 12, 9, 14, 30, 0, 0, time.UTC)
  updated := created.Add(time.Hour)
  for _, tc := range []struct {
    entry Secret
    want time.Time
  }{
    {Secret{}, time.Time{}},
    {Secret{CreatedAt: created}, created},
    {Secret{UpdatedAt: updated}, updated},
    {Secret{CreatedAt: created, UpdatedAt: updated}, updated},
  } {
    if got := tc.entry.Timestamp(); got != tc.want {
      t.Fatalf("Timestamp = %v, want %v", got, tc.want)
    }
  }
}

func TestTimestampJSONRoundTrip(t *testing.T) {
  entry := New("name", "value")
  data, err := json.Marshal(entry)
  if err != nil { t.Fatal(err) }
  var fields map[string]json.RawMessage
  if err := json.Unmarshal(data, &fields); err != nil { t.Fatal(err) }
  if fields["createdAt"] == nil || fields["updatedAt"] == nil {
    t.Fatal("Timestamp metadata missing from JSON")
  }
  var decoded Secret
  if err := json.Unmarshal(data, &decoded); err != nil { t.Fatal(err) }
  if decoded != entry { t.Fatal("Timestamps did not survive JSON round trip") }
}
