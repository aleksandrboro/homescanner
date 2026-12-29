package scan

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aleksandrboro/homescanner/logger"
	"github.com/spf13/cobra"
)

const (
	minPort = 1
	maxPort = 65535
)

var (
	top100 = []int{
		// 1–10: базовые и сетевые сервисы
		53,   // DNS (TCP)
		22,   // SSH / SFTP
		80,   // HTTP
		443,  // HTTPS
		445,  // SMB
		139,  // NetBIOS session
		3389, // RDP
		8080, // HTTP alt
		8443, // HTTPS alt
		8000, // HTTP alt / dev

		// 11–20: камера, печать, умный дом, роутеры
		554,  // RTSP
		8554, // RTSP alt
		631,  // IPP / CUPS
		9100, // JetDirect / печать
		1883, // MQTT
		8883, // MQTT TLS
		8123, // Home Assistant
		8291, // MikroTik WinBox
		8728, // MikroTik API
		8729, // MikroTik API TLS

		// 21–30: удалённый доступ и службы каталогов
		23,   // Telnet
		21,   // FTP
		990,  // FTPS
		135,  // Windows RPC
		88,   // Kerberos
		389,  // LDAP
		636,  // LDAPS
		3268, // Active Directory Global Catalog
		3269, // Active Directory Global Catalog TLS
		5985, // WinRM HTTP

		// 31–40: удалённое управление, VoIP, VPN, контейнеризация
		5986, // WinRM HTTPS
		5900, // VNC
		5938, // TeamViewer
		5060, // SIP
		5061, // SIP TLS
		1723, // PPTP
		1194, // OpenVPN (TCP)
		179,  // BGP
		2375, // Docker API (без TLS)
		2376, // Docker API (TLS)

		// 41–50: базы данных и очереди
		3306,  // MySQL / MariaDB
		5432,  // PostgreSQL
		27017, // MongoDB
		6379,  // Redis
		11211, // Memcached
		9200,  // Elasticsearch
		5601,  // Kibana
		1433,  // Microsoft SQL Server
		1521,  // Oracle
		5672,  // RabbitMQ AMQP

		// 51–60: брокеры, БД и Kubernetes
		15672, // RabbitMQ management
		61616, // ActiveMQ
		4222,  // NATS
		5984,  // CouchDB
		8091,  // Couchbase
		7474,  // Neo4j HTTP
		7687,  // Neo4j Bolt
		9042,  // Cassandra
		33060, // MySQL X Protocol
		6443,  // Kubernetes API

		// 61–70: веб-разработка и админ-панели
		3000,  // Grafana / dev
		5000,  // dev / container registry
		5173,  // Vite dev server
		4200,  // Angular dev server
		8888,  // HTTP alt / Jupyter
		9000,  // FastCGI / admin
		9090,  // Prometheus / Cockpit
		8006,  // Proxmox VE
		8007,  // Proxmox Backup Server
		10000, // Webmin

		// 71–80: мониторинг и альтернативные веб-порты
		10050, // Zabbix agent
		10051, // Zabbix server
		5666,  // Nagios NRPE
		8081,  // HTTP alt
		8088,  // HTTP alt
		9080,  // HTTP alt
		10443, // HTTPS alt
		9443,  // HTTPS alt / Portainer
		9001,  // HTTP alt / Tor
		2379,  // etcd

		// 81–90: почта и медиа
		25,    // SMTP
		465,   // SMTPS
		587,   // SMTP submission
		110,   // POP3
		143,   // IMAP
		993,   // IMAPS
		995,   // POP3S
		32400, // Plex
		8096,  // Jellyfin / Emby
		8920,  // Jellyfin HTTPS

		// 91–100: медиа, прокси, чаты и видеонаблюдение
		1935,  // RTMP
		7000,  // AirPlay
		2049,  // NFS
		1080,  // SOCKS proxy
		3128,  // Squid proxy
		8118,  // Privoxy
		6667,  // IRC
		6697,  // IRC TLS
		873,   // rsync
		37777, // Dahua DVR/NVR
	}

	dangerousPorts = map[int]bool{
		21:   true,
		23:   true,
		445:  true,
		3389: true,
	}
)

var (
	subnetFlag      string
	hostFlag        string
	portsFlag       string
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

		if subnetFlag != "" && hostFlag != "" {
			logger.Error(errors.New("flags --host and --subnet are mutually exclusive"))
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

		var ips []net.IP

		if hostFlag != "" {
			host := net.ParseIP(hostFlag)
			if host.To4() == nil {
				logger.Error(errors.New("provide correct IP address in host flag"))
				os.Exit(1)
			}

			ips = []net.IP{host.To4()}
		} else {

			interfaces, err := net.Interfaces()
			if err != nil {
				logger.Error(err, "failed to get interfaces")
				os.Exit(1)
			}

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

			ips = make([]net.IP, 0, end-start+1)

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
		}

		validIPs := []net.IP{}
		ipsPorts := make(map[string][]int)
		ports, err := parsePortsFlag(portsFlag)
		if err != nil {
			logger.Error(err)
			os.Exit(1)
		}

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
								if _, ok := ipsPorts[ip.To4().String()]; !ok {
									validIPs = append(validIPs, ip)
								}
								ipsPorts[ip.To4().String()] = append(ipsPorts[ip.To4().String()], p)
							}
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

		if len(validIPs) == 0 {
			fmt.Println("no hosts with open ports found")
		} else {
			fmt.Printf("%-15s %s\n", "HOST", "OPEN PORTS")

			hasDangerous := false

			for _, ip := range validIPs {
				ports := ipsPorts[ip.To4().String()]
				slices.Sort(ports)

				parts := make([]string, 0, len(ports))
				for _, p := range ports {
					part := strconv.Itoa(p)
					if dangerousPorts[p] {
						part += "!"
						hasDangerous = true
					}
					parts = append(parts, part)
				}

				fmt.Printf("%-15s %s\n", ip.String(), strings.Join(parts, ", "))
			}

			if hasDangerous {
				fmt.Println("! dangerous port")
			}
		}
	},
}

func Init(rootCmd *cobra.Command) {
	scanCmd.Flags().StringVar(&subnetFlag, "subnet", "", "subnet to scan in CIDR notation")
	scanCmd.Flags().StringVar(&hostFlag, "host", "", "scan only this single IPv4 host instead of a subnet")
	scanCmd.Flags().StringVar(&portsFlag, "ports", "", "ports to scan: a comma-separated list (22,80,443), a range (1-1024), or a preset (top20, top100)")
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

func parsePortsFlag(portsFlag string) ([]int, error) {
	if portsFlag == "" {
		return []int{53, 80, 443, 22, 445, 8080}, nil
	}

	if portsFlag == "top100" {
		return top100, nil
	}

	if portsFlag == "top20" {
		return top100[:20], nil
	}

	parts := strings.Split(portsFlag, ",")
	ports := make([]int, 0, len(parts))
	contains := make(map[int]bool)

	for _, s := range parts {
		rg := strings.Split(s, "-")
		if len(rg) == 1 {
			port, err := strconv.Atoi(strings.TrimSpace(rg[0]))
			if err != nil {
				return nil, errors.New("invalid port value")
			}

			if port < minPort || port > maxPort {
				return nil, errors.New("port must be in the range from 1 to 65535")
			}

			if contains[port] {
				continue
			}

			ports = append(ports, port)
			contains[port] = true
		} else if len(rg) == 2 {
			start, err := strconv.Atoi(strings.TrimSpace(rg[0]))
			if err != nil {
				return nil, errors.New("invalid port value")
			}

			end, err := strconv.Atoi(strings.TrimSpace(rg[1]))
			if err != nil {
				return nil, errors.New("invalid port value")
			}

			if start < minPort || end > maxPort {
				return nil, errors.New("port must be in the range from 1 to 65535")
			}

			if start > end {
				return nil, errors.New("invalid ports range")
			}

			for port := start; port < end+1; port++ {
				if contains[port] {
					continue
				}

				ports = append(ports, port)
				contains[port] = true
			}
		} else {
			return nil, errors.New("invalid format for --ports flag")
		}
	}

	return ports, nil
}
