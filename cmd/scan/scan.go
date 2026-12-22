package scan

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/aleksandrboro/homescanner/logger"
	"github.com/spf13/cobra"
)

var subnetFlag string

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan the network and check ports",
	Long: `Performs a one-time scan of the local network and reports the discovered devices and their open TCP ports.

If no subnet is specified, it is detected automatically from the current network interface. Flags can be used to limit scanning to a specific subnet or host and to configure the ports, connection timeout, and concurrency.`,
	Run: func(cmd *cobra.Command, args []string) {
		interfaces, err := net.Interfaces()
		if err != nil {
			logger.HaltOnErr(err, "failed to get interfaces")
			return
		}

		var network *net.IPNet

		if subnetFlag != "" {
			_, addr, err := net.ParseCIDR(subnetFlag)
			if err != nil {
				logger.HaltOnErr(err)
				return
			}
			if addr.IP.To4() != nil {
				network = addr
			} else {
				logger.HaltOnErr(errors.New("unsupported subnet format"), "IPv6 is not supported")
				return
			}
		} else {
			addr, err := findPrivateAddr(interfaces)
			if err != nil {
				logger.HaltOnErr(err, "failed to find private address")
				return
			}

			network = addr
		}

		ones, bits := network.Mask.Size()
		if bits != 32 {
			logger.HaltOnErr(errors.New("invalid mask format"), "the mask must be 32 bits size")
			return
		}

		ipv4 := network.IP.To4()
		mask := network.Mask
		networkAddr := ipv4.Mask(mask)

		broadcastAddr := make(net.IP, len(ipv4))
		for i := range ipv4 {
			broadcastAddr[i] = networkAddr[i] | ^mask[i]
		}

		var start, end uint32

		if ones <= 30 {
			start = binary.BigEndian.Uint32(networkAddr) + 1
			end = binary.BigEndian.Uint32(broadcastAddr) - 1
		}

		if ones == 31 {
			start = binary.BigEndian.Uint32(networkAddr)
			end = binary.BigEndian.Uint32(broadcastAddr)
		}

		if ones == 32 {
			start = binary.BigEndian.Uint32(networkAddr)
			end = start
		}

		fmt.Println(networkAddr)
		fmt.Println(broadcastAddr)

		ips := make([]net.IP, 0, end-start+1)

		for {
			ip := make(net.IP, net.IPv4len)
			binary.BigEndian.PutUint32(ip, start)
			ips = append(ips, ip)
			if start == end {
				break
			}
			start++
		}

		for _, ip := range ips {
			fmt.Println(ip)
		}
	},
}

func Init(rootCmd *cobra.Command) {
	scanCmd.Flags().StringVar(&subnetFlag, "subnet", "", "subnet to scan in CIDR notation")
	rootCmd.AddCommand(scanCmd)
}

func findPrivateAddr(interfaces []net.Interface) (*net.IPNet, error) {
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			addrs, err := iface.Addrs()
			if err != nil {
				return nil, err
			}

			for _, addr := range addrs {
				addr, ok := addr.(*net.IPNet)
				if !ok {
					continue
				}

				if addr.IP.To4().IsPrivate() {
					return addr, nil
				}
			}
		}
	}

	return nil, errors.New("no private addrs")
}
