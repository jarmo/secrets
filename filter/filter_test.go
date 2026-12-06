package filter

import (
  "reflect"
  "testing"
)

func TestListStrings(t *testing.T) {
  names := []string{"production-api", "development-api", "İstanbul", "ÕUN ÄÖÜ", "東京🔑秘密"}
  original := append([]string(nil), names...)
  cases := []struct {
    filter string
    want []string
  }{
    {"prdapi", []string{"production-api"}},
    {"API", names[:2]},
    {"ist", names[2:3]},
    {"õäü", names[3:4]},
    {"東🔑密", names[4:]},
    {"missing", nil},
    {"", names},
  }
  for _, tc := range cases {
    if got := List(names, tc.filter, func(name string, matches func(string) bool) bool { return matches(name) }); !reflect.DeepEqual(got, tc.want) {
      t.Fatalf("filter %q: got %v, want %v", tc.filter, got, tc.want)
    }
  }
  if !reflect.DeepEqual(names, original) {
    t.Fatal("filtering modified the input")
  }
  if got := List([]string(nil), "", func(name string, matches func(string) bool) bool { return matches(name) }); got != nil {
    t.Fatal("empty list returned matches")
  }
}
