package cmd

import (
	"github.com/spf13/cobra"
)

func RootCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "homescanner",
		Short: "Monitor your home network",
		Long: `Home Scanner is a command-line utility for monitoring your home network.

It discovers devices connected to the network, identifies their MAC addresses, vendors, and open TCP ports, stores scan history, and notifies you about new devices and network changes.

Only use this program on networks you own or have permission to scan.`,
	}
}
