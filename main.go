package main

import (
	"fmt"

	"github.com/aleksandrboro/homescanner/cmd"
	"github.com/aleksandrboro/homescanner/cmd/scan"
)

func main() {
	rootCmd := cmd.RootCmd()
	scan.Init(rootCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
	}
}
