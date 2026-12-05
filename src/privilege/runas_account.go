package privilege

import "strings"

// ValidRunAsAccount validates the Windows account name accepted by the console fallback.
func ValidRunAsAccount(account string) bool {
	if account == "" || len(account) > 256 || strings.TrimSpace(account) != account {
		return false
	}
	for _, character := range account {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._@\\-", character) {
			continue
		}
		return false
	}
	return true
}
