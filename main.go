package main

import (
	"os"

	"github.com/aleksandrboro/homescanner/cmd"
	"github.com/aleksandrboro/homescanner/cmd/scan"
	"github.com/aleksandrboro/homescanner/logger"
)

func main() {
	rootCmd := cmd.RootCmd()
	scan.Init(rootCmd)

	if err := rootCmd.Execute(); err != nil {
		logger.HaltOnErr(err)
		os.Exit(1)
	}
}
