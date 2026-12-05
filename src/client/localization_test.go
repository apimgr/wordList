package main

import (
	"errors"
	"testing"
)

type localizedExitError struct {
	code int
}

func (err localizedExitError) Error() string { return "unclassified failure" }
func (err localizedExitError) ExitCode() int { return err.code }

func TestLocalizeClientErrorFallbacks(t *testing.T) {
	if got := localizeClientError("en", nil); got != "" {
		t.Fatalf("nil client error localized to %q", got)
	}
	for _, test := range []error{
		errors.New("server URL must be an absolute URL"),
		errors.New("unsupported shell powershell"),
		errors.New("no programmable completion for fish"),
		errors.New("unknown option '--mystery'"),
		localizedExitError{code: 2},
		localizedExitError{code: 66},
	} {
		if got := localizeClientError("en", test); got == "" {
			t.Errorf("localizeClientError(%q) returned an empty message", test)
		}
	}
}

func TestLocalizeClientErrorPreservesServerMessage(t *testing.T) {
	message := "The server returned its localized validation message."
	err := withExitCode(65, clientAPIError{message: message})
	if got := localizeClientError("es", err); got != message {
		t.Fatalf("localized API error = %q, want server message %q", got, message)
	}
}

func TestClientErrorTextHelpers(t *testing.T) {
	if got := firstErrorWord(""); got != "" {
		t.Fatalf("firstErrorWord(empty) = %q", got)
	}
	if got := firstErrorWord("--server: missing value"); got != "--server" {
		t.Fatalf("firstErrorWord() = %q", got)
	}
	if got := lastErrorArgument(""); got != "" {
		t.Fatalf("lastErrorArgument(empty) = %q", got)
	}
	if got := lastErrorArgument(`missing "token.txt".`); got != "token.txt" {
		t.Fatalf("lastErrorArgument() = %q", got)
	}
	if got := errorWordAt("no programmable completion", 1); got != "programmable" {
		t.Fatalf("errorWordAt() = %q", got)
	}
	if got := errorWordAt("one", 4); got != "" {
		t.Fatalf("errorWordAt(out of range) = %q", got)
	}
	if got := quotedErrorArgument(`unknown option '--mystery'`); got != "--mystery" {
		t.Fatalf("quotedErrorArgument() = %q", got)
	}
	if got := quotedErrorArgument("unknown option --plain"); got != "--plain" {
		t.Fatalf("quotedErrorArgument(unquoted) = %q", got)
	}
	if got := wordAfter("unable to update /tmp/wordList", "update"); got != "/tmp/wordList" {
		t.Fatalf("wordAfter() = %q", got)
	}
	if got := wordAfter("no marker", "missing"); got != "" {
		t.Fatalf("wordAfter(missing) = %q", got)
	}
	if got := extractServer("request failed at server at https://example.test/path, retry later"); got != "https://example.test/path" {
		t.Fatalf("extractServer() = %q", got)
	}
	if got := extractServer("server unavailable"); got != "" {
		t.Fatalf("extractServer(missing) = %q", got)
	}
	if got := statusAfter("server returned 503 Service Unavailable."); got != "503 Service Unavailable" {
		t.Fatalf("statusAfter() = %q", got)
	}
	if got := statusAfter("request failed"); got != "" {
		t.Fatalf("statusAfter(missing) = %q", got)
	}
}
