package scan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aleksandrboro/homescanner/logger"
	"github.com/spf13/cobra"
)

var (
	subnetFlag      string
	concurrencyFlag int
	timeoutFlag     time.Duration
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan the network and check ports",
	Long: `Performs a one-time scan of the local network and reports the discovered devices and their open TCP ports.

If no subnet is specified, it is detected automatically from the current network interface. Flags can be used to limit scanning to a specific subnet or host and to configure the ports, connection timeout, and concurrency.`,
	Run: func(cmd *cobra.Command, args []string) {
		if concurrencyFlag <= 0 {
			logger.Error(errors.New("concurrency flag must be greater than zero"))
			os.Exit(1)
		}

		if timeoutFlag <= 0 {
			logger.Error(errors.New("timeout flag must be greater than zero"))
			os.Exit(1)
		}

		interfaces, err := net.Interfaces()
		if err != nil {
			logger.Error(err, "failed to get interfaces")
			os.Exit(1)
		}

		scanCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			<-stop
			logger.Info("stopped by CTRL+C")
			cancel()
			signal.Stop(stop)
		}()

		var network *net.IPNet

		if subnetFlag != "" {
			_, addr, err := net.ParseCIDR(subnetFlag)
			if err != nil {
				logger.Error(err)
				os.Exit(1)
			}
			if addr.IP.To4() != nil {
				network = addr
			} else {
				logger.Error(errors.New("unsupported subnet format"), "IPv6 is not supported")
				os.Exit(1)
			}
		} else {
			addr, err := findPrivateAddr(interfaces)
			if err != nil {
				logger.Error(err, "failed to find private address")
				os.Exit(1)
			}

			network = addr
		}

		ones, bits := network.Mask.Size()
		if bits != 32 {
			logger.Error(errors.New("invalid mask format"), "the mask must be 32 bits size")
			os.Exit(1)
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

		ips := make([]net.IP, 0, end-start+1)

	loop:
		for {
			select {
			case <-scanCtx.Done():
				return
			default:
				ip := make(net.IP, net.IPv4len)
				binary.BigEndian.PutUint32(ip, start)
				ips = append(ips, ip)
				if start == end {
					break loop
				}
				start++
			}
		}

		validIPs := []net.IP{}
		ports := []int{53, 80, 443, 22, 445, 8080}

		ipSema := make(chan struct{}, concurrencyFlag)
		wg := sync.WaitGroup{}
		mu := sync.Mutex{}
		printMu := sync.Mutex{}

		var checked atomic.Int64
		total := len(ips)

		for _, ip := range ips {
			select {
			case <-scanCtx.Done():
				return
			case ipSema <- struct{}{}:
				wg.Go(func() {
					defer func() {
						<-ipSema
					}()

					portsSema := make(chan struct{}, concurrencyFlag)
					portsWg := sync.WaitGroup{}
					ctx, cancel := context.WithCancel(scanCtx)
					defer cancel()

					for _, p := range ports {
						portsSema <- struct{}{}
						portsWg.Go(func() {
							defer func() {
								<-portsSema
							}()

							dialer := net.Dialer{
								Timeout: timeoutFlag,
							}

							conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(p)))
							if err != nil {
								return
							}

							conn.Close()
							mu.Lock()
							select {
							case <-ctx.Done():
								mu.Unlock()
								return
							default:
								validIPs = append(validIPs, ip)
							}
							cancel()
							mu.Unlock()
						})
					}

					portsWg.Wait()

					n := checked.Add(1)

					printMu.Lock()
					fmt.Printf("\rchecked %d/%d", n, total)
					printMu.Unlock()
				})
			}
		}

		wg.Wait()
		fmt.Println()

		sort.Slice(validIPs, func(i, j int) bool {
			return binary.BigEndian.Uint32(validIPs[i].To4()) < binary.BigEndian.Uint32(validIPs[j].To4())
		})

		for _, ip := range validIPs {
			fmt.Println(ip)
		}
	},
}

func Init(rootCmd *cobra.Command) {
	scanCmd.Flags().StringVar(&subnetFlag, "subnet", "", "subnet to scan in CIDR notation")
	scanCmd.Flags().IntVar(&concurrencyFlag, "concurrency", 10, "the number of simultaneously processed IP addresses")
	scanCmd.Flags().DurationVar(&timeoutFlag, "timeout", 1*time.Second, "the maximum processing time for a sing tcp connection")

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
