package list

import (
  "strings"
  "sort"
  "unicode"
  "github.com/jarmo/secrets/secret"
)

func Execute(secrets []secret.Secret, filter string) []secret.Secret {
  // Lowercase the query once, then scan each field without copying secret values.
  query := []rune(strings.ToLower(filter))
  var matches []secret.Secret
  for _, secret := range secrets {
    if secret.Id.String() == filter ||
         fuzzyMatch(secret.Name, query) ||
         fuzzyMatch(secret.Value, query) {
      matches = append(matches, secret)
    }
  }

  return sortByName(matches)
}

// fuzzyMatch reports whether all query runes appear in order (not necessarily
// consecutively). The query must already be lowercased.
func fuzzyMatch(value string, query []rune) bool {
  if len(query) == 0 {
    return true
  }
  next := 0
  for _, character := range value {
    if unicode.ToLower(character) == query[next] {
      next++
      if next == len(query) {
        return true
      }
    }
  }
  return false
}

func sortByName(secrets []secret.Secret) []secret.Secret {
  sort.Slice(secrets, func(i, j int) bool { return strings.ToLower(secrets[i].Name) < strings.ToLower(secrets[j].Name) })
  return secrets
}
