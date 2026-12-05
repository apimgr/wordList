package audit

import "testing"

func TestConfigFileAuditSourceRequiresAnonymousSystemActor(t *testing.T) {
	valid := Event{
		Event: "config.file_changed", Category: "configuration", Severity: "info",
		Actor: Actor{Type: "system"}, Result: "success", Source: "config_file",
	}
	if err := validateEvent(valid); err != nil {
		t.Fatalf("validate config file event: %v", err)
	}
	for name, actor := range map[string]Actor{
		"owner":     {Type: "owner", ID: "owner-1"},
		"operator":  {Type: "operator", ID: "operator-1"},
		"system ID": {Type: "system", ID: "editor"},
		"system IP": {Type: "system", IP: "192.0.2.1"},
	} {
		t.Run(name, func(t *testing.T) {
			event := valid
			event.Actor = actor
			if err := validateEvent(event); err == nil {
				t.Fatalf("validateEvent(%s actor) succeeded", name)
			}
		})
	}
}
