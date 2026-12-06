package list

import (
  "reflect"
  "testing"
  "github.com/jarmo/secrets/secret"
)

func TestFuzzyFiltering(t *testing.T) {
  production := secret.New("Production API", "opaque")
  development := secret.New("Development API", "opaque")
  staging := secret.New("Staging", "Database read-only token")
  unicode := secret.New("ÕUN ÄÖÜ", "東京🔑秘密")
  split := secret.New("ab", "cd")
  repeated := secret.New("Banana", "opaque")
  entries := []secret.Secret{staging, unicode, production, split, repeated, development}
  original := append([]secret.Secret(nil), entries...)
  cases := []struct {
    name, filter string
    want         []secret.Secret
  }{
    {"name gaps", "prdapi", []secret.Secret{production}},
    {"value gaps", "DBRDTKN", []secret.Secret{staging}},
    {"substring", "API", []secret.Secret{development, production}},
    {"unicode case", "õäü", []secret.Secret{unicode}},
    {"unicode value", "東🔑密", []secret.Secret{unicode}},
    {"repeated characters", "bnn", []secret.Secret{repeated, staging}},
    {"too many repetitions", "bnnn", nil},
    {"wrong order", "apipr", nil},
    {"no cross-field matching", "abcd", nil},
    {"missing", "zzzzz", nil},
    {"exact ID", production.Id.String(), []secret.Secret{production}},
    {"empty", "", []secret.Secret{split, repeated, development, production, staging, unicode}},
  }
  for _, tc := range cases {
    t.Run(tc.name, func(t *testing.T) {
      if got := Execute(entries, tc.filter); !reflect.DeepEqual(got, tc.want) {
        t.Fatalf("filter %q: got %d matches, want %d; check match membership and order", tc.filter, len(got), len(tc.want))
      }
    })
  }
  if !reflect.DeepEqual(entries, original) {
    t.Fatal("filtering modified the input")
  }
}

func TestFuzzyFilteringSimpleUnicodeLowercase(t *testing.T) {
  entry := secret.New("İstanbul", "opaque")
  if got := Execute([]secret.Secret{entry}, "ist"); len(got) != 1 || got[0] != entry {
    t.Fatal("Unicode simple lowercase did not match")
  }
}

func TestFuzzyFilteringDoesNotMatchPartialID(t *testing.T) {
  entry := secret.New("name", "value")
  // Every UUID contains a hyphen, while neither of the searchable fields does.
  if got := Execute([]secret.Secret{entry}, "-"); len(got) != 0 {
    t.Fatal("partial ID matched")
  }
}
