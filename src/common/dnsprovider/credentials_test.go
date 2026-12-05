package dnsprovider

import (
	"os"
	"testing"
)

func TestWithCredentialsRestoresEnvironment(t *testing.T) {
	t.Setenv("WORDLIST_TEST_DNS_CREDENTIAL", "original")
	operationErr := os.ErrInvalid
	err := WithCredentials(map[string]string{"WORDLIST_TEST_DNS_CREDENTIAL": "temporary"}, func() error {
		if got := os.Getenv("WORDLIST_TEST_DNS_CREDENTIAL"); got != "temporary" {
			t.Fatalf("credential during operation = %q, want temporary", got)
		}
		return operationErr
	})
	if err != operationErr {
		t.Fatalf("WithCredentials() error = %v, want %v", err, operationErr)
	}
	if got := os.Getenv("WORDLIST_TEST_DNS_CREDENTIAL"); got != "original" {
		t.Fatalf("credential after operation = %q, want original", got)
	}
}
