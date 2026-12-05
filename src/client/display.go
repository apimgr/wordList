package main

import "github.com/apimgr/wordList/src/common/display"

func remoteClientSession() bool {
	return display.DetectDisplayEnv().IsRemoteSession()
}
