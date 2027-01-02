///////////////////////////////////////////////////////////////////////////////////////////////////
// DPS8M Proxy - proxy_fix_test.go
// Copyright (c) 2026-2027 Jeffrey H. Johnson
// Copyright (c) 2026-2027 The DPS8M Development Team
// SPDX-License-Identifier: MIT
// scspell-id: 9ffc84b2-edc8-11f1-9b31-80ee73e9b8e7
///////////////////////////////////////////////////////////////////////////////////////////////////

// DPS8M Proxy
//
//nolint:godoclint,nolintlint
package main

///////////////////////////////////////////////////////////////////////////////////////////////////

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/ssh"
	"golang.org/x/text/encoding/charmap"
)

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestReloadListsFailsWithoutReplacingActiveLists( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	originalBlacklistFile := blacklistFile
	originalWhitelistFile := whitelistFile
	originalBlacklist := blacklistedNetworks
	originalWhitelist := whitelistedNetworks
	originalLogOutput := log.Writer()

	defer func() {
		blacklistFile = originalBlacklistFile
		whitelistFile = originalWhitelistFile

		networksMutex.Lock()

		blacklistedNetworks = originalBlacklist
		whitelistedNetworks = originalWhitelist

		networksMutex.Unlock()

		log.SetOutput(originalLogOutput)
	}()

	log.SetOutput(io.Discard)

	tmpDir := t.TempDir()
	blacklistPath := filepath.Join(tmpDir, "blacklist.txt")
	whitelistPath := filepath.Join(tmpDir, "whitelist.txt")

	err := osWriteFile(blacklistPath, []byte("192.0.2.10\n"))
	if err != nil {
		t.Fatalf("write blacklist: %v", err)
	}

	err = osWriteFile(whitelistPath, []byte("198.51.100.20\n"))
	if err != nil {
		t.Fatalf("write whitelist: %v", err)
	}

	blacklistFile = blacklistPath
	whitelistFile = whitelistPath

	err = reloadLists()
	if err != nil {
		t.Fatalf("initial valid list load failed: %v", err)
	}

	networksMutex.RLock()

	oldBlacklist := append([]*net.IPNet(nil), blacklistedNetworks...)
	oldWhitelist := append([]*net.IPNet(nil), whitelistedNetworks...)

	networksMutex.RUnlock()

	if len(oldBlacklist) != 1 || len(oldWhitelist) != 1 {
		t.Fatalf("unexpected active lists after valid load: blacklist=%d whitelist=%d",
			len(oldBlacklist), len(oldWhitelist))
	}

	err = osWriteFile(blacklistPath, []byte("203.0.113.30\n"))
	if err != nil {
		t.Fatalf("replace blacklist: %v", err)
	}

	whitelistFile = filepath.Join(tmpDir, "missing-whitelist.txt")

	err = reloadLists()
	if err == nil {
		t.Fatal("reloadLists() succeeded with an unreadable configured whitelist")
	}

	networksMutex.RLock()

	gotBlacklist := append([]*net.IPNet(nil), blacklistedNetworks...)
	gotWhitelist := append([]*net.IPNet(nil), whitelistedNetworks...)

	networksMutex.RUnlock()

	if len(gotBlacklist) != 1 || gotBlacklist[0].String() != oldBlacklist[0].String() {
		t.Fatalf("failed reload replaced active blacklist: got %v, want %v",
			gotBlacklist, oldBlacklist)
	}

	if len(gotWhitelist) != 1 || gotWhitelist[0].String() != oldWhitelist[0].String() {
		t.Fatalf("failed reload replaced active whitelist: got %v, want %v",
			gotWhitelist, oldWhitelist)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestReloadListsReturnsErrorOnInitialACLFailures( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	originalBlacklistFile := blacklistFile
	originalWhitelistFile := whitelistFile
	originalBlacklist := blacklistedNetworks
	originalWhitelist := whitelistedNetworks
	originalLogOutput := log.Writer()

	defer func() {
		blacklistFile = originalBlacklistFile
		whitelistFile = originalWhitelistFile

		networksMutex.Lock()

		blacklistedNetworks = originalBlacklist
		whitelistedNetworks = originalWhitelist

		networksMutex.Unlock()

		log.SetOutput(originalLogOutput)
	}()

	log.SetOutput(io.Discard)

	tmpDir := t.TempDir()

	tests := []struct {
		name          string
		blacklistFile string
		whitelistFile string
	}{
		{
			name:          "blacklist read failure",
			blacklistFile: filepath.Join(tmpDir, "missing-blacklist.txt"),
		},
		{
			name:          "whitelist read failure",
			whitelistFile: filepath.Join(tmpDir, "missing-whitelist.txt"),
		},
		{
			name:          "both ACL read failures",
			blacklistFile: filepath.Join(tmpDir, "missing-blacklist-both.txt"),
			whitelistFile: filepath.Join(tmpDir, "missing-whitelist-both.txt"),
		},
	}

	for _, tt := range tests { //nolint:paralleltest,tparallel,nolintlint
		t.Run(tt.name, func(t *testing.T) {
			blacklistFile = tt.blacklistFile
			whitelistFile = tt.whitelistFile

			networksMutex.Lock()

			blacklistedNetworks = nil
			whitelistedNetworks = nil

			networksMutex.Unlock()

			err := reloadLists()
			if err == nil {
				t.Fatal("reloadLists() succeeded with a missing configured ACL")
			}

			networksMutex.RLock()

			blacklistLen := len(blacklistedNetworks)
			whitelistLen := len(whitelistedNetworks)

			networksMutex.RUnlock()

			if blacklistLen != 0 || whitelistLen != 0 {
				t.Fatalf("failed initial load modified active ACLs: blacklist=%d whitelist=%d",
					blacklistLen, whitelistLen)
			}
		})
	}

	invalidPath := filepath.Join(tmpDir, "invalid-blacklist.txt")

	err := osWriteFile(invalidPath, []byte("not-an-ip-or-network\n"))
	if err != nil {
		t.Fatalf("write invalid blacklist: %v", err)
	}

	blacklistFile = invalidPath
	whitelistFile = ""

	networksMutex.Lock()

	blacklistedNetworks = nil
	whitelistedNetworks = nil

	networksMutex.Unlock()

	err = reloadLists()
	if err == nil {
		t.Fatal("reloadLists() succeeded with malformed ACL content")
	}

	networksMutex.RLock()

	blacklistLen := len(blacklistedNetworks)
	whitelistLen := len(whitelistedNetworks)

	networksMutex.RUnlock()

	if blacklistLen != 0 || whitelistLen != 0 {
		t.Fatalf("malformed initial ACL modified active lists: blacklist=%d whitelist=%d",
			blacklistLen, whitelistLen)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestReloadListsWhitelistOnlyInstallsDefaultDeny( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	originalBlacklistFile := blacklistFile
	originalWhitelistFile := whitelistFile
	originalBlacklist := blacklistedNetworks
	originalWhitelist := whitelistedNetworks
	originalLogOutput := log.Writer()

	defer func() {
		blacklistFile = originalBlacklistFile
		whitelistFile = originalWhitelistFile

		networksMutex.Lock()

		blacklistedNetworks = originalBlacklist
		whitelistedNetworks = originalWhitelist

		networksMutex.Unlock()

		log.SetOutput(originalLogOutput)
	}()

	log.SetOutput(io.Discard)

	blacklistFile = ""
	whitelistFile = filepath.Join(t.TempDir(), "whitelist.txt")

	err := osWriteFile(whitelistFile, []byte("192.0.2.10\n"))
	if err != nil {
		t.Fatalf("write whitelist: %v", err)
	}

	err = reloadLists()
	if err != nil {
		t.Fatalf("valid whitelist-only load failed: %v", err)
	}

	networksMutex.RLock()

	blacklist := append([]*net.IPNet(nil), blacklistedNetworks...)
	whitelist := append([]*net.IPNet(nil), whitelistedNetworks...)

	networksMutex.RUnlock()

	if len(blacklist) != 2 || len(whitelist) != 1 {
		t.Fatalf("whitelist-only policy not installed: blacklist=%d whitelist=%d",
			len(blacklist), len(whitelist))
	}

	for _, ip := range []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")} {
		blocked := false

		for _, network := range blacklist {
			if network.Contains(ip) {
				blocked = true

				break
			}
		}

		if !blocked {
			t.Errorf("whitelist-only policy does not default-deny %s", ip)
		}
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestReserveConnectionSlot(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	var counter atomic.Uint64

	const limit = uint64(7)

	const attempts = 64

	var winners atomic.Uint64

	var wg sync.WaitGroup

	start := make(chan struct{})

	for range attempts {
		wg.Go(func() {
			<-start

			if reserveConnectionSlot(&counter, limit) {
				winners.Add(1)
			}
		})
	}

	close(start)
	wg.Wait()

	got := winners.Load()
	if got != limit {
		t.Fatalf("successful reservations = %d, want %d", got, limit)
	}

	got = counter.Load()
	if got != limit {
		t.Fatalf("reserved connection count = %d, want %d", got, limit)
	}

	if !reserveConnectionSlot(&counter, 0) {
		t.Fatal("unlimited connection mode rejected a reservation")
	}

	got = counter.Load()
	if got != limit+1 {
		t.Fatalf("unlimited reservation count = %d, want %d", got, limit+1)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestReleaseConnectionSlot(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	originalCount := connectionsInFlight.Load()
	originalGraceful := gracefulShutdownMode.Load()

	defer func() {
		connectionsInFlight.Store(originalCount)
		gracefulShutdownMode.Store(originalGraceful)
	}()

	gracefulShutdownMode.Store(false)
	connectionsInFlight.Store(1)

	releaseConnectionSlot()

	got := connectionsInFlight.Load()
	if got != 0 {
		t.Fatalf("connectionsInFlight after release = %d, want 0", got)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestConnectionCancelRunsExactlyOnce(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	var calls atomic.Uint64

	conn := &Connection{
		cancelFunc: func() { calls.Add(1) },
	}

	const callers = 32

	var wg sync.WaitGroup

	for range callers {
		wg.Go(func() {
			conn.cancel()
		})
	}

	wg.Wait()

	got := calls.Load()
	if got != 1 {
		t.Fatalf("cancel function called %d times, want exactly once", got)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestConnectionTimeoutBounds(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	originalTimeMax := timeMax
	originalTimeDefMax := timeDefMax

	defer func() {
		timeMax = originalTimeMax
		timeDefMax = originalTimeDefMax
	}()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	conn := &Connection{
		startTime:       now.Add(-4 * time.Second),
		isDefaultTarget: false,
	}

	timeMax = 20 * time.Second
	timeDefMax = 0

	got, want := boundedConnectionTimeout(conn, 30*time.Second, now), 16*time.Second
	if got != want {
		t.Fatalf("global time-max bound = %s, want %s", got, want)
	}

	conn.isDefaultTarget = true
	timeDefMax = 10 * time.Second

	got, want = boundedConnectionTimeout(conn, 30*time.Second, now), 6*time.Second
	if got != want {
		t.Fatalf("default-target time-max bound = %s, want %s", got, want)
	}

	conn.isDefaultTarget = false
	timeMax = 0

	got, want = boundedConnectionTimeout(conn, 30*time.Second, now), 30*time.Second
	if got != want {
		t.Fatalf("unlimited time-max bound = %s, want %s", got, want)
	}

	got = boundedConnectionTimeout(conn, 0, now)
	if got != 0 {
		t.Fatalf("disabled dial-timeout without time-max = %s, want 0", got)
	}

	timeMax = 20 * time.Second

	got, want = boundedConnectionTimeout(conn, 0, now), 16*time.Second
	if got != want {
		t.Fatalf("disabled dial-timeout with time-max = %s, want remaining budget %s", got, want)
	}

	timeMax = 4 * time.Second

	got = boundedConnectionTimeout(conn, 30*time.Second, now)
	if got >= 0 {
		t.Fatalf("exactly exhausted connection budget = %s, want an immediate timeout", got)
	}

	timeMax = 2 * time.Second

	got = boundedConnectionTimeout(conn, 30*time.Second, now)
	if got >= 0 {
		t.Fatalf("expired connection budget = %s, want an immediate timeout", got)
	}

	got = boundedConnectionTimeout(conn, 0, now)
	if got >= 0 {
		t.Fatalf(
			"expired connection budget with disabled dial-timeout = %s, want an immediate timeout",
			got,
		)
	}

	timeMax = 5 * time.Second

	got, want = effectiveSSHHandshakeTimeout(), 5*time.Second
	if got != want {
		t.Fatalf("SSH handshake timeout = %s, want %s", got, want)
	}

	timeMax = 60 * time.Second

	got, want = effectiveSSHHandshakeTimeout(), sshHandshakeTimeout
	if got != want {
		t.Fatalf("SSH handshake timeout = %s, want default %s", got, want)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestDialTimeoutValidation(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	original := backendDialTimeout
	defer func() { backendDialTimeout = original }()

	backendDialTimeout = -time.Second

	err := validateTimeouts()
	if err == nil || !strings.Contains(err.Error(), "--dial-timeout") {
		t.Fatalf("negative dial timeout validation error = %v, want --dial-timeout error", err)
	}

	backendDialTimeout = 0

	err = validateTimeouts()
	if err != nil {
		t.Fatalf("zero dial timeout should disable only the deadline: %v", err)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestContextUntilDoneCancelsOnSignal(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	done := make(chan struct{})

	ctx, cancel := contextUntilDone(context.Background(), done)
	defer cancel()

	close(done)

	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("child context was not canceled when the signal channel closed")
	}

	parent, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	child, childCancel := contextUntilDone(parent, make(chan struct{}))

	parentCancel()

	select {
	case <-child.Done():
	case <-time.After(time.Second):
		childCancel()
		t.Fatal("child context was not canceled with its parent")
	}

	childCancel()
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestTelnetStreamDecoderPreservesFragmentedCommands( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	stream := []byte{
		'a', 0x82,
		TelcmdIAC, TelcmdWILL, TeloptEcho,
		TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetIs, 'X',
		TelcmdIAC, TelcmdIAC, 'Y', TelcmdIAC, TelcmdSE,
		0x82,
	}

	want := append([]byte{'a'}, []byte("é")...)
	want = append(want,
		TelcmdIAC, TelcmdWILL, TeloptEcho,
		TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetIs, 'X',
		TelcmdIAC, TelcmdIAC, 'Y', TelcmdIAC, TelcmdSE,
	)
	want = append(want, []byte("é")...)

	for first := 0; first <= len(stream); first++ {
		for second := first; second <= len(stream); second++ {
			decoder := &telnetStreamDecoder{decoder: charmap.CodePage437.NewDecoder()}

			got := make([]byte, 0, len(want))
			got = append(got, decoder.Decode(stream[:first])...)
			got = append(got, decoder.Decode(stream[first:second])...)
			got = append(got, decoder.Decode(stream[second:])...)
			got = append(got, decoder.Flush()...)

			if !bytes.Equal(got, want) {
				t.Fatalf("fragmented decode at [%d,%d]:\n got %v\nwant %v",
					first, second, got, want)
			}
		}
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestTelnetStreamDecoderIncompleteCommands( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	decoder := &telnetStreamDecoder{decoder: charmap.CodePage437.NewDecoder()}

	first := decoder.Decode([]byte{TelcmdIAC, TelcmdWILL})
	if !bytes.Equal(first, []byte{TelcmdIAC, TelcmdWILL}) {
		t.Fatalf("incomplete negotiation prefix = %v, want IAC WILL", first)
	}

	second := decoder.Decode([]byte{TeloptEcho, 'A'})
	if !bytes.Equal(second, []byte{TeloptEcho, 'A'}) {
		t.Fatalf("negotiation option and following data = %v, want %v",
			second, []byte{TeloptEcho, 'A'})
	}

	decoder = &telnetStreamDecoder{decoder: charmap.CodePage437.NewDecoder()}
	first = decoder.Decode([]byte{TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetIs, 'X', TelcmdIAC})
	second = decoder.Decode([]byte{TelcmdSE, 0x82})
	second = append(second, decoder.Flush()...)

	want := make([]byte, 0, 9)
	want = append(want, TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetIs, 'X', TelcmdIAC, TelcmdSE)
	want = append(want, "é"...)

	got := make([]byte, 0, len(first)+len(second))
	got = append(got, first...)
	got = append(got, second...)

	if !bytes.Equal(got, want) {
		t.Fatalf("fragmented subnegotiation = %v, want %v", got, want)
	}

	decoder = &telnetStreamDecoder{decoder: charmap.CodePage437.NewDecoder()}

	got = decoder.Decode([]byte{TelcmdIAC})
	if len(got) != 0 {
		t.Fatalf("trailing IAC was emitted before its next byte: %v", got)
	}

	got = decoder.Flush()
	if !bytes.Equal(got, []byte{TelcmdIAC}) {
		t.Fatalf("Flush() = %v, want one literal IAC", got)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestTerminalTypeSanitizationAndEscaping( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	originalNoSanitize := noSanitize
	defer func() { noSanitize = originalNoSanitize }()

	input := "x\r\n\xff"

	noSanitize = false

	gotStr, wantStr := sanitizeTerminalType(input), "x???"
	if gotStr != wantStr {
		t.Fatalf("sanitized terminal type = %q, want %q", gotStr, wantStr)
	}

	noSanitize = true

	gotStr = sanitizeTerminalType(input)
	if gotStr != input {
		t.Fatalf("--no-sanitize terminal type = %q, want original %q", gotStr, input)
	}

	gotStr, wantStr = sanitizeForLog("x\r\né"), "x??é"
	if gotStr != wantStr {
		t.Fatalf("log sanitization with --no-sanitize = %q, want %q", gotStr, wantStr)
	}

	gotStr, wantStr = sanitizeForLog("x\r\n\xff"), "x??\xff"
	if gotStr != wantStr {
		t.Fatalf("--no-sanitize did not preserve non-control terminal bytes: %q, want %q",
			gotStr, wantStr)
	}

	got := encodeTelnetSubnegotiation(
		TeloptTTYPE, TelnetIs,
		[]byte{'A', TelcmdIAC, 'B'},
	)

	want := []byte{
		TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetIs,
		'A', TelcmdIAC, TelcmdIAC, 'B',
		TelcmdIAC, TelcmdSE,
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("encoded TTYPE = %v, want %v", got, want)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

type testSSHChannel struct {
	reader     io.Reader
	stderr     bytes.Buffer
	closeCount atomic.Uint64
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (channel *testSSHChannel) Read(p []byte) (int, error) {
	n, err := channel.reader.Read(p)
	if err != nil {
		return n, fmt.Errorf("read test SSH channel: %w", err)
	}

	return n, nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (channel *testSSHChannel) Write(p []byte) (int, error) {
	return len(p), nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (channel *testSSHChannel) Close() error {
	channel.closeCount.Add(1)

	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (channel *testSSHChannel) CloseWrite() error {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (channel *testSSHChannel) SendRequest(string, bool, []byte) (bool, error) {
	return false, nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (channel *testSSHChannel) Stderr() io.ReadWriter {
	return &channel.stderr
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestWatchMonitorInputSignalsDisconnect( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "Ctrl-]", input: "\x1d"},
		{name: "channel EOF", input: "ordinary input"},
	}

	for _, tt := range tests { //nolint:paralleltest,tparallel,nolintlint
		t.Run(tt.name, func(t *testing.T) {
			channel := &testSSHChannel{reader: strings.NewReader(tt.input)}
			done := watchMonitorInput(channel, "test")

			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("monitor input reader did not terminate")
			}

			got := channel.closeCount.Load()
			if got != 0 {
				t.Fatalf("monitor input reader closed the channel %d times", got)
			}
		})
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestDialDestHonorsContextAndConnects(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	conn, err := dialDest(ctx, "127.0.0.1:1", time.Second)
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("dial with canceled context = (%v, %v), want (nil, context.Canceled)", conn, err)
	}

	expiredCtx, expiredCancel := context.WithDeadline(
		context.Background(), time.Now().Add(-time.Second),
	)
	defer expiredCancel()

	conn, err = dialDest(expiredCtx, "127.0.0.1:1", time.Second)
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial with expired context = (%v, %v), want (nil, context.DeadlineExceeded)",
			conn, err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TCP: %v", err)
	}
	defer func() { _ = listener.Close() }()

	accepted := make(chan struct{})

	go func() {
		remote, acceptErr := listener.Accept()
		if acceptErr == nil {
			_ = remote.Close()
		}

		close(accepted)
	}()

	conn, err = dialDest(context.Background(), listenerAddr(t, listener), time.Second)
	if err != nil {
		t.Fatalf("dial local TCP listener: %v", err)
	}

	_ = conn.Close()

	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("TCP listener did not accept the dial")
	}

	if runtime.GOOS != "windows" && runtime.GOOS != "plan9" {
		socketPath := filepath.Join(t.TempDir(), "proxy-test.sock")

		unixListener, listenErr := net.Listen("unix", socketPath)
		if listenErr != nil {
			t.Fatalf("listen UNIX socket: %v", listenErr)
		}

		defer func() { _ = unixListener.Close() }()

		unixAccepted := make(chan struct{})

		go func() {
			remote, acceptErr := unixListener.Accept()
			if acceptErr == nil {
				_ = remote.Close()
			}

			close(unixAccepted)
		}()

		unixConn, dialErr := dialDest(context.Background(), socketPath, time.Second)
		if dialErr != nil {
			t.Fatalf("dial local UNIX socket: %v", dialErr)
		}

		_ = unixConn.Close()

		select {
		case <-unixAccepted:
		case <-time.After(time.Second):
			t.Fatal("UNIX listener did not accept the dial")
		}
	}

	noDeadlineListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for no-deadline TCP dial: %v", err)
	}
	defer func() { _ = noDeadlineListener.Close() }()

	noDeadlineAccepted := make(chan struct{})

	go func() {
		remote, acceptErr := noDeadlineListener.Accept()
		if acceptErr == nil {
			_ = remote.Close()
		}

		close(noDeadlineAccepted)
	}()

	noDeadlineConn, err := dialDest(context.Background(), listenerAddr(t, noDeadlineListener), 0)
	if err != nil {
		t.Fatalf("dial with disabled deadline: %v", err)
	}

	_ = noDeadlineConn.Close()

	select {
	case <-noDeadlineAccepted:
	case <-time.After(time.Second):
		t.Fatal("no-deadline TCP listener did not accept the dial")
	}

	canceledNoDeadlineCtx, canceledNoDeadline := context.WithCancel(context.Background())
	canceledNoDeadline()

	conn, err = dialDest(canceledNoDeadlineCtx, "127.0.0.1:1", 0)
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf(
			"dial with canceled no-deadline context = (%v, %v), want (nil, context.Canceled)",
			conn, err,
		)
	}

	conn, err = dialDest(context.Background(), "127.0.0.1:1", -time.Nanosecond)
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf(
			"dial with expired connection budget = (%v, %v), want (nil, context.DeadlineExceeded)",
			conn, err,
		)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func waitForConnectionMapCount(t *testing.T, want int) {
	t.Helper()

	deadline := time.Now().Add(time.Second)

	for {
		connectionsMutex.Lock()

		got := len(connections)

		connectionsMutex.Unlock()

		if got == want {
			return
		}

		if time.Now().After(deadline) {
			t.Fatalf("connection map count = %d, want %d", got, want)
		}

		time.Sleep(time.Millisecond)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestHandleConnClosesTransportAfterSessionHandlerReturns( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	defer goleak.VerifyNone(t)

	originalNoLog := noLog
	originalNoBanner := noBanner
	originalTelnetHostPort := telnetHostPort
	originalAltHosts := altHosts
	originalTimeMax := timeMax
	originalTimeDefMax := timeDefMax
	originalBackendDialTimeout := backendDialTimeout
	originalGraceful := gracefulShutdownMode.Load()
	originalDeny := denyNewConnectionsMode.Load()
	originalLogOutput := log.Writer()

	connectionsMutex.Lock()

	originalConnections := connections
	originalShareableConnections := shareableConnections
	originalReservations := reservedSessionIDs
	connections = make(map[string]*Connection)
	shareableConnections = make(map[string]*Connection)
	reservedSessionIDs = make(map[string]struct{})

	connectionsMutex.Unlock()

	networksMutex.Lock()

	originalBlacklist := blacklistedNetworks
	originalWhitelist := whitelistedNetworks
	blacklistedNetworks = nil
	whitelistedNetworks = nil

	networksMutex.Unlock()

	originalInFlight := connectionsInFlight.Load()
	connectionsInFlight.Store(0)

	defer func() {
		noLog = originalNoLog
		noBanner = originalNoBanner
		telnetHostPort = originalTelnetHostPort
		altHosts = originalAltHosts
		timeMax = originalTimeMax
		timeDefMax = originalTimeDefMax
		backendDialTimeout = originalBackendDialTimeout

		gracefulShutdownMode.Store(originalGraceful)
		denyNewConnectionsMode.Store(originalDeny)
		log.SetOutput(originalLogOutput)

		connectionsMutex.Lock()

		connections = originalConnections
		shareableConnections = originalShareableConnections
		reservedSessionIDs = originalReservations

		connectionsMutex.Unlock()

		networksMutex.Lock()

		blacklistedNetworks = originalBlacklist
		whitelistedNetworks = originalWhitelist

		networksMutex.Unlock()

		connectionsInFlight.Store(originalInFlight)
	}()

	log.SetOutput(io.Discard)

	noLog = true
	noBanner = true
	altHosts = map[string]string{"proxy-test": "invalid-target"} //nolint:goconst,nolintlint
	timeMax = 0
	timeDefMax = 0

	gracefulShutdownMode.Store(false)
	denyNewConnectionsMode.Store(false)

	telnetHostPort = "127.0.0.1:23" //nolint:goconst,nolintlint

	_, privateKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate SSH host key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("create SSH host signer: %v", err)
	}

	var mldsaSigner ssh.Signer

	compositeKey, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	switch {
	case errors.Is(err, errors.ErrUnsupported):
		t.Logf("ML-DSA host-key handshake is unavailable in this build: %v", err)

	case err != nil:
		t.Fatalf("generate ML-DSA SSH host key: %v", err)

	default:
		mldsaSigner, err = ssh.NewSignerFromKey(compositeKey)
		if err != nil {
			t.Fatalf("create ML-DSA SSH host signer: %v", err)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SSH test socket: %v", err)
	}
	defer func() { _ = listener.Close() }()

	clientRaw, err := net.Dial("tcp", listenerAddr(t, listener))
	if err != nil {
		t.Fatalf("connect SSH test socket: %v", err)
	}

	serverRaw, err := listener.Accept()
	if err != nil {
		_ = clientRaw.Close()

		t.Fatalf("accept SSH test socket: %v", err)
	}

	if !reserveConnectionSlot(&connectionsInFlight, 0) {
		t.Fatal("unlimited connection reservation failed")
	}

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)

		handleConn(serverRaw, signer, signer, signer, mldsaSigner)
	}()

	defer func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()

		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Error("handleConn did not exit during test cleanup")
		}
	}()

	clientConfig := &ssh.ClientConfig{
		User:            "proxy-test",
		Auth:            []ssh.AuthMethod{ssh.Password("not-used-by-proxy")},
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		Timeout:         5 * time.Second,
	}

	if mldsaSigner != nil {
		clientConfig.HostKeyAlgorithms = []string{ssh.KeyAlgoMLDSA44Ed25519}
		clientConfig.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key.Type() != ssh.KeyAlgoMLDSA44Ed25519 {
				return fmt.Errorf("SSH host key type = %q, want %q",
					key.Type(), ssh.KeyAlgoMLDSA44Ed25519)
			}

			return nil
		}
	}

	clientConn, channels, requests, err := ssh.NewClientConn(clientRaw,
		listenerAddr(t, listener), clientConfig)
	if err != nil {
		_ = clientRaw.Close()

		t.Fatalf("SSH client handshake: %v", err)
	}

	client := ssh.NewClient(clientConn, channels, requests)

	defer func() { _ = client.Close() }()

	waitForConnectionMapCount(t, 1)

	connectionsMutex.Lock()

	activeReservationCount := len(reservedSessionIDs)

	connectionsMutex.Unlock()

	if activeReservationCount != 1 {
		t.Fatalf("session ID reservations = %d while connection is active, want 1",
			activeReservationCount)
	}

	channel, channelRequests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open SSH session channel: %v", err)
	}

	go ssh.DiscardRequests(channelRequests)

	_, err = channel.SendRequest("shell", true, nil)
	if err != nil {
		t.Fatalf("request SSH shell: %v", err)
	}

	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConn did not close after its session handler returned")
	}

	got := connectionsInFlight.Load()
	if got != 0 {
		t.Fatalf("connectionsInFlight = %d after teardown, want 0", got)
	}

	connectionsMutex.Lock()

	activeConnections := len(connections)
	shareableCount := len(shareableConnections)
	reservedCount := len(reservedSessionIDs)

	connectionsMutex.Unlock()

	if activeConnections != 0 || shareableCount != 0 || reservedCount != 0 {
		t.Fatalf("connection maps not cleaned: connections=%d shareable=%d reservations=%d",
			activeConnections, shareableCount, reservedCount)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestHandleConnTimesOutWaitingForFirstSessionChannel( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	defer goleak.VerifyNone(t)

	originalNoLog := noLog
	originalNoBanner := noBanner
	originalTelnetHostPort := telnetHostPort
	originalAltHosts := altHosts
	originalTimeMax := timeMax
	originalTimeDefMax := timeDefMax
	originalGraceful := gracefulShutdownMode.Load()
	originalDeny := denyNewConnectionsMode.Load()
	originalLogOutput := log.Writer()

	connectionsMutex.Lock()

	originalConnections := connections
	originalShareableConnections := shareableConnections
	originalReservations := reservedSessionIDs
	connections = make(map[string]*Connection)
	shareableConnections = make(map[string]*Connection)
	reservedSessionIDs = make(map[string]struct{})

	connectionsMutex.Unlock()

	networksMutex.Lock()

	originalBlacklist := blacklistedNetworks
	originalWhitelist := whitelistedNetworks
	blacklistedNetworks = nil
	whitelistedNetworks = nil

	networksMutex.Unlock()

	originalInFlight := connectionsInFlight.Load()
	connectionsInFlight.Store(0)

	defer func() {
		noLog = originalNoLog
		noBanner = originalNoBanner
		telnetHostPort = originalTelnetHostPort
		altHosts = originalAltHosts
		timeMax = originalTimeMax
		timeDefMax = originalTimeDefMax

		gracefulShutdownMode.Store(originalGraceful)
		denyNewConnectionsMode.Store(originalDeny)
		log.SetOutput(originalLogOutput)

		connectionsMutex.Lock()

		connections = originalConnections
		shareableConnections = originalShareableConnections
		reservedSessionIDs = originalReservations

		connectionsMutex.Unlock()

		networksMutex.Lock()

		blacklistedNetworks = originalBlacklist
		whitelistedNetworks = originalWhitelist

		networksMutex.Unlock()

		connectionsInFlight.Store(originalInFlight)
	}()

	log.SetOutput(io.Discard)

	noLog = true
	noBanner = true
	altHosts = make(map[string]string)
	timeMax = 3 * time.Second
	timeDefMax = 0

	gracefulShutdownMode.Store(false)
	denyNewConnectionsMode.Store(false)

	telnetHostPort = "127.0.0.1:23"

	_, privateKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate SSH host key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("create SSH host signer: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SSH test socket: %v", err)
	}
	defer func() { _ = listener.Close() }()

	clientRaw, err := net.Dial("tcp", listenerAddr(t, listener))
	if err != nil {
		t.Fatalf("connect SSH test socket: %v", err)
	}

	serverRaw, err := listener.Accept()
	if err != nil {
		t.Fatalf("accept SSH test socket: %v", err)
	}

	if !reserveConnectionSlot(&connectionsInFlight, 0) {
		t.Fatal("unlimited connection reservation failed")
	}

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)

		handleConn(serverRaw, signer, signer, signer, nil)
	}()

	defer func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()

		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Error("handleConn did not exit during test cleanup")
		}
	}()

	clientConfig := &ssh.ClientConfig{
		User:            "proxy-test",
		Auth:            []ssh.AuthMethod{ssh.Password("not-used-by-proxy")},
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		Timeout:         5 * time.Second,
	}

	clientConn, channels, requests, err := ssh.NewClientConn(clientRaw,
		listenerAddr(t, listener), clientConfig)
	if err != nil {
		t.Fatalf("SSH client handshake: %v", err)
	}

	client := ssh.NewClient(clientConn, channels, requests)
	defer func() { _ = client.Close() }()

	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConn did not close after the first-session-channel timeout")
	}

	got := connectionsInFlight.Load()
	if got != 0 {
		t.Fatalf("connectionsInFlight = %d after timeout teardown, want 0", got)
	}

	connectionsMutex.Lock()

	activeConnections := len(connections)
	shareableCount := len(shareableConnections)
	reservedCount := len(reservedSessionIDs)

	connectionsMutex.Unlock()

	if activeConnections != 0 || shareableCount != 0 || reservedCount != 0 {
		t.Fatalf(
			"connection maps not cleaned post-timeout: connections=%d shareable=%d reservations=%d",
			activeConnections, shareableCount, reservedCount,
		)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestHandleConnCleansUpDisconnectedMonitorSession( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	defer goleak.VerifyNone(t)

	originalNoLog := noLog
	originalNoBanner := noBanner
	originalTelnetHostPort := telnetHostPort
	originalAltHosts := altHosts
	originalTimeMax := timeMax
	originalTimeDefMax := timeDefMax
	originalGraceful := gracefulShutdownMode.Load()
	originalDeny := denyNewConnectionsMode.Load()
	originalLogOutput := log.Writer()

	monitoredCtx, monitoredCancel := context.WithCancel(context.Background())

	connectionsMutex.Lock()

	originalConnections := connections
	originalShareableConnections := shareableConnections
	originalReservations := reservedSessionIDs
	connections = make(map[string]*Connection)
	reservedSessionIDs = make(map[string]struct{})
	shareableConnections = map[string]*Connection{
		"proxy-monitor": {
			ID:        "monitored-session",
			cancelCtx: monitoredCtx,
		},
	}

	connectionsMutex.Unlock()

	networksMutex.Lock()

	originalBlacklist := blacklistedNetworks
	originalWhitelist := whitelistedNetworks
	blacklistedNetworks = nil
	whitelistedNetworks = nil

	networksMutex.Unlock()

	originalInFlight := connectionsInFlight.Load()
	connectionsInFlight.Store(0)

	defer func() {
		monitoredCancel()

		noLog = originalNoLog
		noBanner = originalNoBanner
		telnetHostPort = originalTelnetHostPort
		altHosts = originalAltHosts
		timeMax = originalTimeMax
		timeDefMax = originalTimeDefMax

		gracefulShutdownMode.Store(originalGraceful)
		denyNewConnectionsMode.Store(originalDeny)
		log.SetOutput(originalLogOutput)

		connectionsMutex.Lock()

		connections = originalConnections
		shareableConnections = originalShareableConnections
		reservedSessionIDs = originalReservations

		connectionsMutex.Unlock()

		networksMutex.Lock()

		blacklistedNetworks = originalBlacklist
		whitelistedNetworks = originalWhitelist

		networksMutex.Unlock()

		connectionsInFlight.Store(originalInFlight)
	}()

	log.SetOutput(io.Discard)

	noLog = true
	noBanner = true
	altHosts = make(map[string]string)
	timeMax = 0
	timeDefMax = 0

	gracefulShutdownMode.Store(false)
	denyNewConnectionsMode.Store(false)

	telnetHostPort = "127.0.0.1:23"

	_, privateKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatalf("generate SSH host key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("create SSH host signer: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen SSH test socket: %v", err)
	}
	defer func() { _ = listener.Close() }()

	clientRaw, err := net.Dial("tcp", listenerAddr(t, listener))
	if err != nil {
		t.Fatalf("connect SSH test socket: %v", err)
	}

	serverRaw, err := listener.Accept()
	if err != nil {
		_ = clientRaw.Close()

		t.Fatalf("accept SSH test socket: %v", err)
	}

	if !reserveConnectionSlot(&connectionsInFlight, 0) {
		t.Fatal("unlimited connection reservation failed")
	}

	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)

		handleConn(serverRaw, signer, signer, signer, nil)
	}()

	defer func() {
		_ = clientRaw.Close()
		_ = serverRaw.Close()

		select {
		case <-handlerDone:
		case <-time.After(5 * time.Second):
			t.Error("handleConn did not exit during monitor test cleanup")
		}
	}()

	clientConfig := &ssh.ClientConfig{
		User:            "proxy-monitor",
		Auth:            []ssh.AuthMethod{ssh.Password("not-used-by-proxy")},
		HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error { return nil },
		Timeout:         5 * time.Second,
	}

	clientConn, channels, requests, err := ssh.NewClientConn(clientRaw,
		listenerAddr(t, listener), clientConfig)
	if err != nil {
		t.Fatalf("SSH client handshake: %v", err)
	}

	client := ssh.NewClient(clientConn, channels, requests)
	defer func() { _ = client.Close() }()

	waitForConnectionMapCount(t, 1)

	channel, channelRequests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open monitor SSH session channel: %v", err)
	}

	go ssh.DiscardRequests(channelRequests)

	_, err = channel.SendRequest("shell", true, nil)
	if err != nil {
		t.Fatalf("request monitor SSH shell: %v", err)
	}

	err = channel.Close()
	if err != nil {
		t.Fatalf("close monitor SSH channel: %v", err)
	}

	select {
	case <-handlerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConn did not clean up after monitor channel EOF")
	}

	got := connectionsInFlight.Load()
	if got != 0 {
		t.Fatalf("connectionsInFlight = %d after monitor teardown, want 0", got)
	}

	connectionsMutex.Lock()

	activeConnections := len(connections)
	reservedCount := len(reservedSessionIDs)
	remainingShareable := shareableConnections["proxy-monitor"]

	connectionsMutex.Unlock()

	if activeConnections != 0 || reservedCount != 0 {
		t.Fatalf(
			"connection bookkeeping unclean after monitor teardown: connections=%d reservations=%d",
			activeConnections, reservedCount,
		)
	}

	if remainingShareable == nil || remainingShareable.ID != "monitored-session" {
		t.Fatal("monitor teardown removed or replaced the monitored target's shareable entry")
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func listenerAddr(t *testing.T, listener net.Listener) string {
	t.Helper()

	addr := listener.Addr()
	if addr == nil {
		t.Fatal("listener returned nil address")
	}

	return addr.String()
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func osWriteFile(path string, data []byte) error {
	err := os.WriteFile(path, data, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestMonitorChannelsForTargetSkipsUninitializedChannel( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	target := &Connection{ID: "target"}
	monitor := &Connection{monitoredConnection: target}
	monitor.monitoring.Store(true)

	got := monitorChannelsForTargetLocked(map[string]*Connection{
		"monitor": monitor,
		"nil":     nil,
	}, target.ID)

	if len(got) != 0 {
		t.Fatalf("monitor channels = %d, want 0 before the session channel is initialized",
			len(got))
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func sendNaws(conn *Connection, width, height uint32) {
	conn.nawsNegotiationMutex.Lock()

	defer conn.nawsNegotiationMutex.Unlock()

	sendNawsLocked(conn, width, height)
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestNAWSNegotiationStateTransitions(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	conn := &Connection{}
	recorder := &recordingNetConn{}
	conn.telnetConn = recorder

	assertLastWrite := func(label string, want []byte) {
		t.Helper()

		if len(recorder.writes) == 0 {
			t.Fatalf("%s: no TELNET writes recorded", label)
		}

		got := recorder.writes[len(recorder.writes)-1]
		if !bytes.Equal(got, want) {
			t.Errorf("%s write = %v, want %v", label, got, want)
		}
	}

	if !offerNAWS(conn) {
		t.Fatal("initial NAWS offer was not sent")
	}

	if offerNAWS(conn) {
		t.Fatal("duplicate initial NAWS offer was sent")
	}

	got := len(recorder.writes)
	if got != 1 {
		t.Fatalf("initial NAWS offer writes = %d, want 1", got)
	}

	assertLastWrite("initial NAWS offer", []byte{TelcmdIAC, TelcmdWILL, TeloptNAWS})

	response, sendResponse := updateNAWSNegotiation(conn, TelcmdDO)
	if sendResponse {
		t.Fatalf("initial DO response = %s, want no response because WILL was already offered",
			cmdName(response))
	}

	if !conn.nawsActive.Load() {
		t.Fatal("NAWS was not activated after DO")
	}

	writeCount := len(recorder.writes)

	sendNaws(conn, 80, 24)

	got = len(recorder.writes)
	if got != writeCount+1 {
		t.Fatalf("NAWS writes after DO = %d, want %d", got, writeCount+1)
	}

	assertLastWrite("NAWS window update", []byte{
		TelcmdIAC, TelcmdSB, TeloptNAWS, 0, 80, 0, 24, TelcmdIAC, TelcmdSE,
	})

	response, sendResponse = updateNAWSNegotiation(conn, TelcmdDONT)
	if !sendResponse || response != TelcmdWONT {
		t.Fatalf("DONT response = (%s, %t), want (WONT, true)",
			cmdName(response), sendResponse)
	}

	assertLastWrite("DONT response", []byte{TelcmdIAC, TelcmdWONT, TeloptNAWS})

	if conn.nawsActive.Load() {
		t.Fatal("NAWS remained active after DONT")
	}

	writeCount = len(recorder.writes)

	sendNaws(conn, 100, 40)

	got = len(recorder.writes)
	if got != writeCount {
		t.Fatalf("NAWS writes after DONT = %d, want no additional writes (count %d)",
			got, writeCount)
	}

	response, sendResponse = updateNAWSNegotiation(conn, TelcmdDONT)
	if sendResponse {
		t.Fatalf("repeated DONT response = %s, want no response", cmdName(response))
	}

	response, sendResponse = updateNAWSNegotiation(conn, TelcmdDO)
	if !sendResponse || response != TelcmdWILL {
		t.Fatalf("renegotiation DO response = (%s, %t), want (WILL, true)",
			cmdName(response), sendResponse)
	}

	assertLastWrite("renegotiation DO response", []byte{TelcmdIAC, TelcmdWILL, TeloptNAWS})

	if !conn.nawsActive.Load() {
		t.Fatal("NAWS was not reactivated after renegotiation DO")
	}

	response, sendResponse = updateNAWSNegotiation(conn, TelcmdDO)
	if sendResponse {
		t.Fatalf("repeated DO response = %s, want no response", cmdName(response))
	}

	response, sendResponse = updateNAWSNegotiation(conn, TelcmdDONT)
	if !sendResponse || response != TelcmdWONT {
		t.Fatalf("second DONT response = (%s, %t), want (WONT, true)",
			cmdName(response), sendResponse)
	}

	assertLastWrite("second DONT response", []byte{TelcmdIAC, TelcmdWONT, TeloptNAWS})

	if conn.nawsActive.Load() {
		t.Fatal("NAWS remained active after second DONT")
	}

	if !offerNAWS(conn) {
		t.Fatal("PTY-triggered NAWS re-offer was not sent after DONT")
	}

	assertLastWrite("PTY-triggered NAWS re-offer", []byte{TelcmdIAC, TelcmdWILL, TeloptNAWS})

	response, sendResponse = updateNAWSNegotiation(conn, TelcmdDO)
	if sendResponse {
		t.Fatalf("DO after PTY-triggered offer response = %s, want no response",
			cmdName(response))
	}

	if !conn.nawsActive.Load() {
		t.Fatal("NAWS was not activated after PTY-triggered offer")
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestConcurrentNAWSOffersSendOnlyOnce(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	conn := &Connection{}
	recorder := &recordingNetConn{}
	conn.telnetConn = recorder

	const count = 64

	var offers atomic.Uint64

	var wg sync.WaitGroup

	for range count {
		wg.Go(func() {
			if offerNAWS(conn) {
				offers.Add(1)
			}
		})
	}

	wg.Wait()

	got := offers.Load()
	if got != 1 {
		t.Fatalf("successful concurrent NAWS offers = %d, want 1", got)
	}

	if len(recorder.writes) != 1 {
		t.Fatalf("concurrent NAWS offer writes = %d, want 1", len(recorder.writes))
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

type recordingNetConn struct {
	writes     [][]byte
	closeCount atomic.Uint64
	closeErr   error
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) Read([]byte) (int, error) {
	return 0, io.EOF
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) Write(data []byte) (int, error) {
	conn.writes = append(conn.writes, append([]byte(nil), data...))

	return len(data), nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) Close() error {
	conn.closeCount.Add(1)

	return conn.closeErr
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) LocalAddr() net.Addr {
	return &net.TCPAddr{}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) SetDeadline(time.Time) error {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) SetReadDeadline(time.Time) error {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (conn *recordingNetConn) SetWriteDeadline(time.Time) error {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestReserveSessionIDLocked(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	connectionsMutex.Lock()

	originalReservations := reservedSessionIDs

	reservedSessionIDs = make(map[string]struct{})
	defer func() {
		reservedSessionIDs = originalReservations

		connectionsMutex.Unlock()
	}()

	activeConnections := map[string]*Connection{
		"active1": {},
	}

	if reserveSessionIDLocked("active1", activeConnections) {
		t.Fatal("reserved an ID already present in the active connection map")
	}

	if !reserveSessionIDLocked("reserved", activeConnections) {
		t.Fatal("failed to reserve an unused session ID")
	}

	if reserveSessionIDLocked("reserved", activeConnections) {
		t.Fatal("reserved the same session ID twice")
	}

	delete(reservedSessionIDs, "reserved")

	if !reserveSessionIDLocked("reserved", activeConnections) {
		t.Fatal("failed to reserve an ID after its previous reservation was released")
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestNewSessionIDReservationsAreUniqueConcurrently( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	connectionsMutex.Lock()

	originalReservations := reservedSessionIDs
	reservedSessionIDs = make(map[string]struct{})

	connectionsMutex.Unlock()

	defer func() {
		connectionsMutex.Lock()

		reservedSessionIDs = originalReservations

		connectionsMutex.Unlock()
	}()

	const count = 256

	activeConnections := make(map[string]*Connection)
	ids := make(chan string, count)

	var wg sync.WaitGroup

	for range count {
		wg.Go(func() {
			ids <- newSessionID(activeConnections, &connectionsMutex)
		})
	}

	wg.Wait()
	close(ids)

	seen := make(map[string]struct{}, count)
	for id := range ids {
		_, exists := seen[id]
		if exists {
			t.Fatalf("concurrent session ID reservation returned duplicate ID %q", id)
		}

		seen[id] = struct{}{}
	}

	if len(seen) != count {
		t.Fatalf("reserved %d unique session IDs, want %d", len(seen), count)
	}

	connectionsMutex.Lock()

	reservationCount := len(reservedSessionIDs)

	connectionsMutex.Unlock()

	if reservationCount != count {
		t.Fatalf("session ID reservation map contains %d entries, want %d",
			reservationCount, count)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestSelectMDNSInterfaceAddresses(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	interfaces := []net.Interface{
		{Index: 1, Name: "v4-only", Flags: net.FlagUp | net.FlagMulticast},
		{Index: 2, Name: "dual-stack", Flags: net.FlagUp | net.FlagMulticast},
		{Index: 3, Name: "v6-only", Flags: net.FlagUp | net.FlagMulticast},
		{Index: 4, Name: "down", Flags: net.FlagMulticast},
		{Index: 5, Name: "loopback", Flags: net.FlagUp | net.FlagLoopback | net.FlagMulticast},
		{Index: 6, Name: "no-multicast", Flags: net.FlagUp},
	}

	interfaceAddresses := map[int][]net.IP{
		1: {net.ParseIP("192.0.2.10"), net.ParseIP("169.254.1.10")},
		2: {
			net.ParseIP("192.0.2.20"),
			net.ParseIP("2001:db8::20"),
			net.ParseIP("fe80::20"),
		},
		3: {
			net.ParseIP("2001:db8::30"),
			net.ParseIP("fe80::30"),
			net.ParseIP("fe80::20"),
		},
		4: {net.ParseIP("192.0.2.40")},
		5: {net.ParseIP("192.0.2.50"), net.ParseIP("2001:db8::50")},
		6: {net.ParseIP("192.0.2.60"), net.ParseIP("2001:db8::60")},
	}

	tests := []struct {
		name         string
		listenerAddr *net.TCPAddr
		want         map[int][]string
	}{
		{
			name:         "IPv4 wildcard selects IPv4 addresses from IPv4 and dual-stack interfaces",
			listenerAddr: &net.TCPAddr{IP: net.IPv4zero, Port: 2222},
			want: map[int][]string{
				1: {"192.0.2.10", "169.254.1.10"},
				2: {"192.0.2.20"},
			},
		},
		{
			name:         "IPv6 wildcard selects IPv6 addresses from dual-stack and IPv6-only interfaces",
			listenerAddr: &net.TCPAddr{IP: net.IPv6unspecified, Port: 2222},
			want: map[int][]string{
				2: {"2001:db8::20", "fe80::20"}, //nolint:goconst,nolintlint
				3: {"2001:db8::30", "fe80::30", "fe80::20"},
			},
		},
		{
			name:         "specific IPv4 listener advertises only its bound address",
			listenerAddr: &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 2222},
			want: map[int][]string{
				2: {"192.0.2.20"},
			},
		},
		{
			name:         "specific IPv4 link-local listener does not require an interface zone",
			listenerAddr: &net.TCPAddr{IP: net.ParseIP("169.254.1.10"), Port: 2222},
			want: map[int][]string{
				1: {"169.254.1.10"},
			},
		},
		{
			name:         "specific IPv6 listener advertises only its bound address",
			listenerAddr: &net.TCPAddr{IP: net.ParseIP("2001:db8::30"), Port: 2222},
			want: map[int][]string{
				3: {"2001:db8::30"},
			},
		},
		{
			name:         "link-local IPv6 listener is scoped to its named interface",
			listenerAddr: &net.TCPAddr{IP: net.ParseIP("fe80::20"), Port: 2222, Zone: "dual-stack"},
			want: map[int][]string{
				2: {"fe80::20"},
			},
		},
		{
			name:         "link-local IPv6 listener is scoped to its numeric interface index",
			listenerAddr: &net.TCPAddr{IP: net.ParseIP("fe80::20"), Port: 2222, Zone: "3"},
			want: map[int][]string{
				3: {"fe80::20"},
			},
		},
		{
			name:         "link-local IPv6 listener without a zone is not advertised",
			listenerAddr: &net.TCPAddr{IP: net.ParseIP("fe80::20"), Port: 2222},
			want:         map[int][]string{},
		},
	}

	for _, tt := range tests { //nolint:paralleltest,tparallel,nolintlint
		t.Run(tt.name, func(t *testing.T) {
			got := selectMDNSInterfaceAddresses(tt.listenerAddr, interfaces, interfaceAddresses)

			if len(got) != len(tt.want) {
				t.Fatalf("selected %d interfaces, want %d", len(got), len(tt.want))
			}

			for _, selected := range got {
				wantIPs, exists := tt.want[selected.iface.Index]
				if !exists {
					t.Errorf("unexpected interface selected: %s (%d)",
						selected.iface.Name, selected.iface.Index)

					continue
				}

				gotIPs := make([]string, 0, len(selected.ips))
				for _, ip := range selected.ips {
					gotIPs = append(gotIPs, ip.String())
				}

				if strings.Join(gotIPs, ",") != strings.Join(wantIPs, ",") {
					t.Errorf("interface %s addresses = %v, want %v",
						selected.iface.Name, gotIPs, wantIPs)
				}
			}
		})
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestPendingNAWSWindowChangeSurvivesInitialNegotiation( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	tests := []struct {
		name          string
		initialWindow *nawsSize
	}{
		{name: "unset initial dimensions"},
		{name: "zero initial dimensions", initialWindow: &nawsSize{}},
	}

	for _, tt := range tests { //nolint:paralleltest,tparallel,nolintlint
		t.Run(tt.name, func(t *testing.T) {
			conn := &Connection{nawsKick: make(chan struct{}, 1)}
			recorder := &recordingNetConn{}
			conn.telnetConn = recorder

			if tt.initialWindow != nil {
				conn.initialWindow.Store(tt.initialWindow)
			}

			if !offerNAWS(conn) {
				t.Fatal("initial NAWS offer was not sent")
			}

			kickNaws(conn, 100, 30)
			kickNaws(conn, 120, 40)

			select {
			case <-conn.nawsKick:
			default:
				t.Fatal("initial window-change did not wake the NAWS sender")
			}

			// The sender can consume this wake-up before DO NAWS, but must retain the size.
			sendPendingNAWS(conn)

			if len(recorder.writes) != 1 {
				t.Fatalf("inactive NAWS writes = %d, want only the initial WILL offer",
					len(recorder.writes))
			}

			response, sendResponse := updateNAWSNegotiation(conn, TelcmdDO)
			if sendResponse {
				t.Fatalf("DO response = %s, want no response because WILL was already offered",
					cmdName(response))
			}

			flushPendingNAWS(conn, 0, 0)

			select {
			case <-conn.nawsKick:
			default:
				t.Fatal("pending window-change was not re-signaled after NAWS activation")
			}

			sendPendingNAWS(conn)

			want := []byte{
				TelcmdIAC, TelcmdSB, TeloptNAWS,
				0, 120, 0, 40,
				TelcmdIAC, TelcmdSE,
			}
			if got := recorder.writes[len(recorder.writes)-1]; !bytes.Equal(got, want) {
				t.Fatalf("pending NAWS packet = %v, want %v", got, want)
			}

			// Re-signaling an unchanged pending value must not send it twice.
			sendPendingNAWS(conn)

			if got, want := len(recorder.writes), 2; got != want {
				t.Fatalf("NAWS writes after duplicate send attempt = %d, want %d", got, want)
			}
		})
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestInitialNAWSSizeIsSentAfterNegotiation( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	conn := &Connection{nawsKick: make(chan struct{}, 1)}
	conn.initialWindow.Store(&nawsSize{width: 80, height: 24})

	recorder := &recordingNetConn{}
	conn.telnetConn = recorder

	if !offerNAWS(conn) {
		t.Fatal("initial NAWS offer was not sent")
	}

	updateNAWSNegotiation(conn, TelcmdDO)
	flushPendingNAWS(conn, 80, 24)

	select {
	case <-conn.nawsKick:
	default:
		t.Fatal("initial window size was not signaled after negotiation")
	}

	sendPendingNAWS(conn)

	if len(recorder.writes) == 0 {
		t.Fatal("no TELNET writes recorded")
	}

	want := []byte{
		TelcmdIAC, TelcmdSB, TeloptNAWS,
		0, 80, 0, 24,
		TelcmdIAC, TelcmdSE,
	}

	got := recorder.writes[len(recorder.writes)-1]
	if !bytes.Equal(got, want) {
		t.Fatalf("initial NAWS packet = %v, want %v", got, want)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestCloseRemoteConnectionOnce(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	tests := []struct {
		name     string
		closeErr error
		wantLog  bool
	}{
		{name: "already closed", closeErr: net.ErrClosed},
		{
			name:     "unexpected close error",
			closeErr: errors.New("synthetic close failure"), wantLog: true,
		},
	}

	for _, tt := range tests { //nolint:paralleltest,tparallel,nolintlint
		t.Run(tt.name, func(t *testing.T) {
			originalLogOutput := log.Writer()

			var logOutput bytes.Buffer

			log.SetOutput(&logOutput)
			defer log.SetOutput(originalLogOutput)

			recorder := &recordingNetConn{closeErr: tt.closeErr}

			var closeOnce sync.Once

			var wg sync.WaitGroup
			for range 16 {
				wg.Go(func() {
					closeRemoteConnectionOnce(recorder, &closeOnce, "test-session")
				})
			}

			wg.Wait()

			if got := recorder.closeCount.Load(); got != 1 {
				t.Fatalf("remote Close() calls = %d, want 1", got)
			}

			gotLog := strings.Contains(logOutput.String(),
				"Error closing remote connection for test-session")
			if gotLog != tt.wantLog {
				t.Fatalf("unexpected close log presence = %t, want %t: %q",
					gotLog, tt.wantLog, logOutput.String())
			}
		})
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestTTYPEUnavailableClearsWeWillState( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	originalDebugNegotiation := debugNegotiation
	originalLogOutput := log.Writer()
	debugNegotiation = false

	log.SetOutput(io.Discard)

	defer func() {
		debugNegotiation = originalDebugNegotiation

		log.SetOutput(originalLogOutput)
	}()

	conn := &Connection{}
	recorder := &recordingNetConn{}
	conn.telnetConn = recorder

	stream := []byte{
		TelcmdIAC, TelcmdDO, TeloptTTYPE,
		TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetSend, TelcmdIAC, TelcmdSE,
		TelcmdIAC, TelcmdSB, TeloptTTYPE, TelnetSend, TelcmdIAC, TelcmdSE,
		TelcmdIAC, TelcmdDONT, TeloptTTYPE,
	}

	ch := &testSSHChannel{reader: strings.NewReader("")}

	negotiateTelnet(bufio.NewReader(bytes.NewReader(stream)), recorder, ch, io.Discard, conn)

	wontCount := 0

	for _, write := range recorder.writes {
		if bytes.Equal(write, []byte{TelcmdIAC, TelcmdWONT, TeloptTTYPE}) {
			wontCount++
		}
	}

	if wontCount != 1 {
		t.Fatalf("WONT TTYPE commands = %d, want exactly 1", wontCount)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

type listTestSSHConn struct{}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) User() string {
	return "test-user"
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) SessionID() []byte {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) ClientVersion() []byte {
	return []byte("SSH-2.0-test-client")
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) ServerVersion() []byte {
	return []byte("SSH-2.0-test-server")
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2222}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 2222}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) SendRequest(string, bool, []byte) (bool, []byte, error) {
	return false, nil, nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

//nolint:ireturn
func (*listTestSSHConn) OpenChannel(string, []byte) (ssh.Channel, <-chan *ssh.Request, error) {
	return nil, nil, errors.New("not implemented")
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) Close() error {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func (*listTestSSHConn) Wait() error {
	return nil
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestListConnectionsContinuesAfterInvalidMonitor( //nolint:paralleltest,tparallel,nolintlint
	t *testing.T,
) {
	originalLogOutput := log.Writer()
	originalStdout := os.Stdout

	log.SetOutput(io.Discard)

	connectionsMutex.Lock()

	originalConnections := connections
	connections = make(map[string]*Connection)

	connectionsMutex.Unlock()

	defer func() {
		log.SetOutput(originalLogOutput)

		os.Stdout = originalStdout

		connectionsMutex.Lock()

		connections = originalConnections

		connectionsMutex.Unlock()
	}()

	newSSHConn := func() *ssh.ServerConn {
		return &ssh.ServerConn{Conn: &listTestSSHConn{}}
	}

	now := time.Now()
	normal := &Connection{
		startTime: now,
		sshConn:   newSSHConn(),
		ID:        "normal-session",
		userName:  "normal-user",
	}
	normal.lastActivityTime.Store(now.UnixNano())

	validMonitor := &Connection{
		startTime:           now.Add(time.Millisecond),
		sshConn:             newSSHConn(),
		monitoredConnection: &Connection{ID: "target-session"},
		ID:                  "valid-monitor",
		userName:            "monitor-user",
	}
	validMonitor.monitoring.Store(true)

	invalidMonitor := &Connection{
		startTime: now.Add(2 * time.Millisecond),
		sshConn:   newSSHConn(),
		ID:        "invalid-monitor",
		userName:  "broken-monitor",
	}
	invalidMonitor.monitoring.Store(true)

	connectionsMutex.Lock()

	connections[normal.ID] = normal
	connections[validMonitor.ID] = validMonitor
	connections[invalidMonitor.ID] = invalidMonitor

	connectionsMutex.Unlock()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("create stdout pipe: %v", err)
	}
	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()

	os.Stdout = writer

	listConnections(false)

	err = writer.Close()
	if err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}

	os.Stdout = originalStdout

	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read captured connection list: %v", err)
	}

	for _, want := range []string{"normal-session", "valid-monitor"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("connection listing omitted %q: %s", want, output)
		}
	}

	if strings.Contains(string(output), "invalid-monitor") {
		t.Fatalf("connection listing included inconsistent monitor entry: %s", output)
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
