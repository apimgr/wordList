package app

import "testing"

func TestCommandNeedsServiceIdentity(t *testing.T) {
	tests := []struct {
		name        string
		update      string
		maintenance string
		args        []string
		want        bool
		install     bool
	}{
		{name: "update check drops", update: "check", want: true},
		{name: "update branch drops", update: "branch", want: true},
		{name: "update install prepares service identity", update: "yes", want: true, install: true},
		{name: "maintenance update check drops", maintenance: "update", args: []string{"check"}, want: true},
		{name: "maintenance update branch drops", maintenance: "update", args: []string{"branch", "stable"}, want: true},
		{name: "maintenance update install prepares service identity", maintenance: "update", args: []string{"yes"}, want: true, install: true},
		{name: "maintenance update defaults to install", maintenance: "update", install: true, want: true},
		{name: "other maintenance commands drop", maintenance: "backup", want: true},
		{name: "ordinary server startup uses startup flow", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := commandNeedsServiceIdentity(test.update, test.maintenance, test.args); got != test.want {
				t.Fatalf("commandNeedsServiceIdentity(%q, %q, %v) = %t, want %t", test.update, test.maintenance, test.args, got, test.want)
			}
			if got := commandIsBinaryInstall(test.update, test.maintenance, test.args); got != test.install {
				t.Fatalf("commandIsBinaryInstall(%q, %q, %v) = %t, want %t", test.update, test.maintenance, test.args, got, test.install)
			}
		})
	}
}
