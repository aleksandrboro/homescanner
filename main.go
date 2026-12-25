package main

import (
	"os"

	cmd "github.com/aleksandrboro/homescanner/cmds"
	"github.com/aleksandrboro/homescanner/cmds/scan"
	"github.com/aleksandrboro/homescanner/logger"
)

func main() {
	rootCmd := cmd.RootCmd()
	scan.Init(rootCmd)

	if err := rootCmd.Execute(); err != nil {
		logger.Error(err)
		os.Exit(1)
	}
}
