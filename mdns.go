///////////////////////////////////////////////////////////////////////////////////////////////////
// DPS8M Proxy - mdns.go
// Copyright (c) 2025-2026 Jeffrey H. Johnson
// Copyright (c) 2025-2026 The DPS8M Development Team
// SPDX-License-Identifier: MIT
// scspell-id: 367608fa-76ec-11f0-80c4-80ee73e9b8e7
///////////////////////////////////////////////////////////////////////////////////////////////////

// DPS8M Proxy
//
//nolint:godoclint,nolintlint
package main

///////////////////////////////////////////////////////////////////////////////////////////////////

import (
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/hashicorp/mdns"
)

///////////////////////////////////////////////////////////////////////////////////////////////////

type mdnsInterfaceAddressSet struct {
	iface *net.Interface
	ips   []net.IP
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func normalizedMDNSIP(ip net.IP) net.IP {
	if ipv4 := ip.To4(); ipv4 != nil {
		return append(net.IP(nil), ipv4...)
	}

	if ipv6 := ip.To16(); ipv6 != nil {
		return append(net.IP(nil), ipv6...)
	}

	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func mdnsInterfaceMatchesZone(iface net.Interface, zone string) bool {
	return zone != "" &&
		(iface.Name == zone || strconv.Itoa(iface.Index) == zone)
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func selectMDNSInterfaceAddresses(listenerAddr *net.TCPAddr,
	interfaces []net.Interface, interfaceAddresses map[int][]net.IP,
) []mdnsInterfaceAddressSet {
	if listenerAddr == nil || listenerAddr.IP == nil {
		return nil
	}

	listenerIP := normalizedMDNSIP(listenerAddr.IP)
	if listenerIP == nil || listenerIP.IsLoopback() || listenerIP.IsMulticast() {
		return nil
	}

	wildcard := listenerIP.IsUnspecified()
	listenerIPv4 := listenerIP.To4() != nil
	linkLocalIPv6Listener := listenerIP.To4() == nil && listenerIP.IsLinkLocalUnicast()

	if !wildcard && linkLocalIPv6Listener && listenerAddr.Zone == "" {
		return nil
	}

	var selected []mdnsInterfaceAddressSet

	for i := range interfaces {
		iface := &interfaces[i]

		if iface.Flags&net.FlagUp == 0 ||
			iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagMulticast == 0 {
			continue
		}

		if linkLocalIPv6Listener && !mdnsInterfaceMatchesZone(*iface, listenerAddr.Zone) {
			continue
		}

		var ifaceIPs []net.IP

		for _, rawIP := range interfaceAddresses[iface.Index] {
			ip := normalizedMDNSIP(rawIP)
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}

			if wildcard {
				if (ip.To4() != nil) != listenerIPv4 {
					continue
				}
			} else if !ip.Equal(listenerIP) {
				continue
			}

			if ip.To4() == nil && ip.IsLinkLocalUnicast() && !wildcard &&
				!mdnsInterfaceMatchesZone(*iface, listenerAddr.Zone) {
				continue
			}

			duplicate := false

			for _, existing := range ifaceIPs {
				if existing.Equal(ip) {
					duplicate = true

					break
				}
			}

			if !duplicate {
				ifaceIPs = append(ifaceIPs, ip)
			}
		}

		if len(ifaceIPs) > 0 {
			selected = append(selected, mdnsInterfaceAddressSet{
				iface: iface,
				ips:   ifaceIPs,
			})
		}
	}

	return selected
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func announceMDNS(listener net.Listener, altHosts map[string]string,
	service, defaultTarget string,
) {
	laddr := listener.Addr()
	if laddr == nil {
		log.Printf("%sError: mDNS listener.Addr() returned nil (impossible)",
			warnPrefix())

		return
	}

	tcpAddr, ok := laddr.(*net.TCPAddr)
	if !ok || tcpAddr == nil || tcpAddr.IP == nil {
		log.Printf("%sError: mDNS listener has unexpected address type %T",
			warnPrefix(), laddr)

		return
	}

	port := tcpAddr.Port
	if port < 1 || port > 65535 {
		log.Printf("%sError: invalid TCP port for mDNS announcement: %d",
			warnPrefix(), port)

		return
	}

	if tcpAddr.IP.IsLoopback() {
		return
	}

	hostname, err := os.Hostname()
	if err != nil {
		log.Printf("%sError getting hostname for mDNS: %v - using default of \"proxy\"",
			toolPrefix(), err)

		hostname = "proxy"
	}

	if !strings.HasSuffix(hostname, ".") {
		hostname += "."
	}

	allInterfaces, err := net.Interfaces()
	if err != nil {
		log.Printf("%sError enumerating network interfaces for mDNS: %s",
			warnPrefix(), err)

		return
	}

	interfaceAddresses := make(map[int][]net.IP, len(allInterfaces))

	for _, iface := range allInterfaces {
		if iface.Flags&net.FlagUp == 0 ||
			iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagMulticast == 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			log.Printf("%sError getting addresses for interface %s: %s",
				warnPrefix(), iface.Name, err)

			continue
		}

		for _, addr := range addrs {
			var ip net.IP

			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP

			case *net.IPAddr:
				ip = v.IP
			}

			if ip != nil {
				interfaceAddresses[iface.Index] = append(
					interfaceAddresses[iface.Index], normalizedMDNSIP(ip),
				)
			}
		}
	}

	targetInterfaces := selectMDNSInterfaceAddresses(
		tcpAddr, allInterfaces, interfaceAddresses,
	)
	if len(targetInterfaces) == 0 {
		log.Printf("%sNo suitable interfaces found for mDNS announcement.",
			warnPrefix())

		return
	}

	var servers []*mdns.Server

	for _, target := range targetInterfaces {
		iface := target.iface
		ifaceIPs := target.ips

		defaultTxt := []string{
			"user=default",
			"target=" + defaultTarget,
		}

		defaultInstance := fmt.Sprintf("default-%d", port)

		defaultService, err := mdns.NewMDNSService(
			defaultInstance, service, "local.", hostname, port, ifaceIPs, defaultTxt,
		)
		if err != nil {
			log.Printf("%sError creating default mDNS service for interface %s: %s",
				alertPrefix(), iface.Name, err)

			continue
		}

		defaultServer, err := mdns.NewServer(
			&mdns.Config{
				Zone:  defaultService,
				Iface: iface,
			},
		)
		if err != nil {
			log.Printf("%sError creating default mDNS server for interface %s: %s",
				alertPrefix(), iface.Name, err)

			continue
		}

		servers = append(servers, defaultServer)

		for name, addr := range altHosts {
			txt := []string{
				"user=" + name,
				"target=" + addr,
			}

			altInstance := fmt.Sprintf("%s-%d",
				name, port)

			altHostService, err := mdns.NewMDNSService(
				altInstance, service, "local.", hostname, port, ifaceIPs, txt,
			)
			if err != nil {
				log.Printf("%sError creating mDNS service for %s on interface %s: %s",
					alertPrefix(), name, iface.Name, err)

				continue
			}

			altServer, err := mdns.NewServer(
				&mdns.Config{
					Zone:  altHostService,
					Iface: iface,
				},
			)
			if err != nil {
				log.Printf("%sError creating mDNS server for %s on interface %s: %s",
					alertPrefix(), name, iface.Name, err)

				continue
			}

			servers = append(servers, altServer)
		}
	}

	if len(servers) > 0 {
		go func() {
			defer recoverGoroutine("mdns shutdown watcher")

			<-shutdownSignal

			for _, srv := range servers {
				_ = srv.Shutdown()
			}
		}()
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Local Variables:
// mode: go
// tab-width: 4
// fill-column: 100
// eval: (setq-local display-fill-column-indicator-column 100)
// eval: (display-fill-column-indicator-mode 1)
// End:
///////////////////////////////////////////////////////////////////////////////////////////////////
// vim: set ft=go noexpandtab tabstop=4 cc=100 :
///////////////////////////////////////////////////////////////////////////////////////////////////
