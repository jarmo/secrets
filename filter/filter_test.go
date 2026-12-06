package filter

import (
  "reflect"
  "strings"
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

func TestCompactFiltering(t *testing.T) {
  cases := []struct {
    name, value, query string
    want bool
  }{
    {"literal", "https://example.com/DASHBOARD", "dashboard", true},
    {"compact abbreviation", "Production API", "prdapi", true},
    {"short abbreviation", "GitHub", "gh", true},
    {"short distant match", "g-----h", "gh", false},
    {"scattered letters", "d1234a1234s1234h1234b1234o1234a1234r1234d", "dashboard", false},
    {"gap limit", "d12345678ashboard", "dashboard", true},
    {"over gap limit", "d123456789ashboard", "dashboard", false},
    {"later incomplete match", "d--------------------dshboard", "dashboard", false},
    {"retry later start", "d--------------------daxshboard", "dashboard", true},
    {"multiline scattered", "data\nserver\nhost\nbackup\nordinary\nrecord", "dashboard", false},
    {"single-line compact", "hostname: dash-board", "dashboard", true},
    {"multiline compact", "hostname: dash-board\nport: 443", "dashboard", true},
    {"middle line compact", "port: 443\n\nhostname: DASH-BOARD\nport: 80", "dashboard", true},
    {"last line compact", "dash\nboard\n\ndash-board", "dashboard", true},
    {"LF boundary", "dash\nboard", "dashboard", false},
    {"CRLF boundary", "dash\r\nboard", "dashboard", false},
    {"CR boundary", "dash\rboard", "dashboard", false},
    {"fuzzy query with newline", "dash-\nboard", "dash\nboard", false},
    {"multiline over gap limit", "port: 443\nd123456789ashboard", "dashboard", false},
    {"CRLF compact", "port: 443\r\ndash-board\r\nport: 80", "dashboard", true},
    {"multiline literal", "hostname: DASHBOARD\nport: 443", "dashboard", true},
    {"explicit newline", "host: DASHBOARD\nport: 443", "dashboard\nport", true},
    {"CRLF literal", "hostname: DASHBOARD\r\nport: 443", "dashboard", true},
    {"carriage return", "dash-board\rport: 443", "dashboard", true},
    {"unicode gaps count runes", "õ🔑🔑ü", "ÕÜ", true},
    {"unicode literal fallback", "İİİstanbul", "iistanbul", true},
    {"overlapping literal", "aaaaab\n", "aaab", true},
    {"long literal", strings.Repeat("A", 65)+"B", strings.Repeat("a", 65)+"b", true},
    {"long query is literal", strings.Repeat("A", 65)+"-B", strings.Repeat("a", 65)+"b", false},
    {"empty query", "", "", true},
    {"empty field", "", "x", false},
  }
  for _, tc := range cases {
    t.Run(tc.name, func(t *testing.T) {
      got := List([]string{tc.value}, tc.query, func(value string, matches func(string) bool) bool { return matches(value) })
      if (len(got) == 1) != tc.want {
        t.Fatalf("match = %t, want %t", len(got) == 1, tc.want)
      }
    })
  }
}
