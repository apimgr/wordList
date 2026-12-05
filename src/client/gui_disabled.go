//go:build !gui || (!linux && !darwin && !windows)

package main

import "errors"

const clientGUISupported = false

func localDisplayAvailable() bool { return false }

func launchClientGUI(serverURL, token, theme, language string, setup ...any) error {
	return errors.New("gui_unavailable: this static client was built without the gui tag")
}
