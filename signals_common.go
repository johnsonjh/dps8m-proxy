//go:build !windows && !plan9 && !wasm

///////////////////////////////////////////////////////////////////////////////////////////////////
// DPS8M Proxy - signals_common.go
// Copyright (c) 2025-2026 Jeffrey H. Johnson
// Copyright (c) 2025-2026 The DPS8M Development Team
// SPDX-License-Identifier: MIT
// scspell-id: 281f4d40-6bd2-11f0-aaf0-80ee73e9b8e7
///////////////////////////////////////////////////////////////////////////////////////////////////

// DPS8M Proxy
//
//nolint:godoclint,nolintlint
package main

///////////////////////////////////////////////////////////////////////////////////////////////////

import (
	"log"
	"os"
	"syscall"
)

///////////////////////////////////////////////////////////////////////////////////////////////////

func handleSignal(s os.Signal) {
	switch s {
	case syscall.SIGHUP:
		log.Printf("%sSIGHUP received: Reloading whitelist and/or blacklist.\r\n",
			bellPrefix())

		_ = reloadLists()

		reopenConsoleLog()

	case syscall.SIGUSR1:
		log.Printf("%sSIGUSR1 received: Initiating graceful shutdown.\r\n",
			bellPrefix())

		gracefulShutdownMode.Store(true)

		connectionsMutex.Lock()

		canShutdown := connectionsInFlight.Load() == 0

		connectionsMutex.Unlock()

		if canShutdown {
			shutdownOnce.Do(
				func() {
					close(shutdownSignal)
				},
			)
		}

	case syscall.SIGUSR2:
		log.Printf("%sSIGUSR2 received: Denying new connections.\r\n",
			bellPrefix())

		denyNewConnectionsMode.Store(true)

	case syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT:
		immediateShutdown()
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
