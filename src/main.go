package main

import (
	"context"
	"errors"
	"log"
	"os"

	"github.com/apimgr/wordList/src/app"
	"github.com/apimgr/wordList/src/config"
)

func main() {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	cfg.Version = Version
	cfg.CommitID = CommitID
	cfg.BuildEpoch = BuildEpoch
	cfg.OfficialSite = OfficialSite
	if err := app.Run(context.Background(), cfg); err != nil {
		if errors.Is(err, app.ErrRestartRequired) {
			os.Exit(75)
		}
		log.Fatal(err)
	}
}
