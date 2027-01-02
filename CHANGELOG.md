<!-- Copyright (c) 2025-2027 Jeffrey H. Johnson -->
<!-- Copyright (c) 2025-2027 The DPS8M Development Team -->
<!-- SPDX-License-Identifier: MIT-0 -->
<!-- scspell-id: 82d273a4-3902-11f1-a5f6-80ee73e9b8e7 -->

# v1.3.7-dev

* TBD

# v1.3.6 (2027-01-02 03:05:43)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.1.1-0.20261222081933-a49b7b44fe81` to
    `v1.1.1-0.20261229120912-c0c50b8b06a4`
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.8.2` to `v0.8.3-0.20261227063530-5879a5bb0c84`.
  * Updated [`miekg/dns`](https://github.com/miekg/dns)
    from `v1.1.74` to `v1.1.75`.
* Build System Improvements
  * Integrated the `gocheck` and `usebacktick` linter into the linting
    process and added a corresponding `make gocheck` target.
  * Install the [`gocheck`](https://github.com/abemedia/gocheck)
    linter tool in the `.lintsetup.sh` script.
* Code Quality & Maintenance
  * Improved code formatting across the project by using the
    `usebacktick` linter and the `fieldorder`
    [`gocheck`](https://github.com/abemedia/gocheck) linter.

# v1.3.5 (2026-12-22 22:13:05)

* Documentation Updates
  * Fixed typo in `CHANGELOG.md` and regenerated project documentation.

# v1.3.4 (2026-12-22 22:04:01)

* Documentation Updates
  * Regenerated project documentation only.

# v1.3.3 (2026-12-22 21:19:53)

* New Features & Improvements
  * Fixed a minor whitespace/indentation typo in the help output.
* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.20.5` to `v1.21.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.61.0` to `v0.62.0`.
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.8.2` to `v0.8.3-0.20261222194535-abba80ef39a6`.
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.1.0` to `v1.1.1-0.20261229210712-db39167e52b6`.
  * Removed [`gorilla/websocket`](https://github.com/gorilla/websocket)
    `v1.5.4-0.20250319132907-e064f32e3674`.
  * Added [`coder/websocket`](https://github.com/coder/websocket)
    `v1.8.17`.
* Code Quality & Maintenance
  * Updated `golangci-lint` rules to allow `arl/statsviz` replacement.
  * Improved the readability of the `pflag` regexp post-processing.
  * Improved version display code with automatic formatting and
    automatic replacement version reporting.

# v1.3.2 (2026-12-10 11:47:25)

* Dependency Updates
  * Updated [`etcd/bbolt`](https://go.etcd.io/bbolt)
    from `v1.5.0` to `v1.5.1`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.60.0` to `v0.61.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.50.0` to `v0.51.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.48.0` to `v0.49.0`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.44.0` to `v0.45.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.63.0` to `v0.65.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.53.0` to `V0.54.0`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.27.4` to `v1.27.5`.

# v1.3.1 (2026-12-05 04:45:57)

* New Features & Improvements
  * Added the new PQC ML-DSA (ML-DSA-44+Ed25519, `ssh-mldsa44-ed25519`)
    as a new SSH host-key type.
  * Changed new RSA keys to 3072-bit by default.
  * Changed new ECDSA keys to 384-bit by default.
* Testing Improvements
  * Added host-key checks and an SSH handshake test (that negotiates
    with the new PQC ML-DSA host-key algorithm).
* Documentation Updates
  * Documented the OpenSSH private-key format required for the new
    ML-DSA (ML-DSA-44+Ed25519) host keys.
* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.59.0` to `v0.60.0`.

# v1.3.0 (2026-12-04 00:32:59)

* New Features & Improvements
  * Added new IPv6 address support to mDNS service announcements.
  * Improved TELNET NAWS state tracking and synchronization.
  * Fixed a race in TELNET NAWS negotiation that could cause an initial
    window-size update to be lost.
  * Fixed connection listing function so an invalid monitor entry no
    longer prevents other connections from being displayed.
  * Prevented duplicate attempts to close the remote connection during
    shutdown, avoiding spurious close warnings.
  * Added a configurable `--dial-timeout` option, defaulting to 30
    seconds, for TCP and UNIX-domain socket connections to the TELNET
    target.
  * Target connection attempts are now properly canceled when the
    associated SSH connection or session terminates.
  * The SSH handshake, first-session-channel, and backend-dial timeouts
    respect applicable `--time-max` and `--time-def-max` limits.
  * Improved terminal-type and log-field sanitization.
  * Corrected TELNET terminal-type (`TTYPE`) handling to properly
    escape IAC bytes in subnegotiation data.
  * Fixed TELNET `TTYPE` negotiation state handling to prevent
    redundant `WONT TTYPE` responses when the client reports an empty
    terminal type.
  * Improved the monitor-session cleanup when the monitoring client
    unexpectedly disconnects or closes its session channel.
  * Fixed TELNET negotiation parsing to correctly handle commands and
    subnegotiations fragmented across multiple TCP reads.
  * Improved overall connection cleanup.
  * Improved SSH connection management to ensure that the SSH transport
    is always closed and connection resources are released.
  * Added a timeout for establishing the first SSH session channel
    (after the SSH handshake).
  * Added a new `--max-connections` option to limit the maximum number
    of concurrent SSH connections.
  * Fixed an issue where an unreadable or invalid access-control list
    could result in configured IP restrictions not being enforced at
    initial startup.
  * Fixed a potential race condition in session ID generation.
  * Removed the unnecessary `EnvironmentFile` from the systemd unit.
  * Updated minimum Android version from 5.0 (API Level 21) to Android
    6.0 (API Level 23) due to updated Android NDK.
* Dependency Updates
  * Updated [`ulikunitz/xz`](https://github.com/ulikunitz/xz)
    from `v0.5.17` to `v0.5.18`.
  * Updated [`gorilla/websocket`](https://github.com/gorilla/websocket)
    from `v1.5.3` to `v1.5.4-0.20250319132907-e064f32e3674`.
  * Updated [`miekg/dns`](https://github.com/miekg/dns)
    from `v1.1.73` to `v1.1.74`.
  * Updated the [Android NDK](https://developer.android.com/ndk/)
    from `r30` to `r31-beta1`.
* Testing Improvements
  * Added some regression tests covering access-control initialization
    and reload failures, connection limits and lifecycle management,
    timeout calculations, fragmented TELNET negotiation sequences,
    monitor disconnections, terminal-type escaping, TELNET backend
    target connection cancellation routines, session ID assignment,
    mDNS handling, and TELNET NAWS negotiation state transitions,
    renegotiation, and window-size updates.
* Documentation Updates
  * Updated comments in `fail2ban/jail.d/dps8m-proxy.conf` to note
    that the default configuration expects `--static-console-log`.

# v1.2.20 (2026-11-23 05:59:50)

* Dependency Updates
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.62.0` to `v0.63.0`.
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.20.4` to `v1.20.5`.

# v1.2.19 (2026-11-13 19:48:43)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260921074312-c966cfef4737` to `v1.1.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.61.0` to `v0.62.0`.
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.20.3` to `v1.20.4`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.49.0` to `v0.50.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.47.0` to `v0.48.0`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.43.0` to `v0.44.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.58.0` to `v0.59.0`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.27.2` to `v1.27.4`.

# v1.2.18 (2026-10-12 12:57:15)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.20.1` to `v1.20.3`.

# v1.2.17 (2026-10-11 17:38:28)

* Dependency Updates
  * Updated [`uber/goleak`](https://go.uber.org/goleak)
    from `v1.3.1-0.20260827201342-503ad8e57afa`
    to `v1.3.1-0.20260915222441-b656bfda2fbf`.
  * Updated [`ulikunitz/xz`](https://github.com/ulikunitz/xz)
    from `v0.5.16` to `v0.5.17`.
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260906095637-161f35afe1f4`
    to `v1.0.11-0.20260921074312-c966cfef4737`.
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.20.0` to `v1.20.1`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.58.0` to `v0.61.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.48.0` to `v0.49.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.57.0` to `v0.58.0`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.42.0` to `v0.43.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.46.0` to `v0.47.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.49.0` to `V0.52.0`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.27.1` to `v1.27.2`.

# v1.2.16 (2026-09-11 16:59:53)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260903041036-d19b08657e10`
    to `v1.0.11-0.20260906095637-161f35afe1f4`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.56.0` to `v0.57.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.47.0` to `v0.48.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.45.0` to `v0.46.0`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.41.0` to `v0.42.0`.
  * Updated the [Android NDK](https://developer.android.com/ndk/)
    from `r30-beta3` to `r30`.

# v1.2.15 (2026-09-03 04:30:52)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260809081120-4f8e9056816a`
    to `v1.0.11-0.20260903041036-d19b08657e10`.
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.19.2` to `v1.20.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.55.0` to `v0.56.0`.

# v1.2.14 (2026-09-02 01:02:30)

* Documentation Updates
  * Updated project documentation.
* Dependency Updates
  * Remove `x/mod` and `x/sync` from `.update-deps.sh` script.
  * Updated [`uber/goleak`](https://go.uber.org/goleak)
    from `v1.3.1-0.20260602155401-5f791e3ef83b`
    to `v1.3.1-0.20260827201342-503ad8e57afa`.
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.8.1` to `v0.8.2`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.27.0` to `v1.27.1`.

# v1.2.13 (2026-08-25 02:36:17)

* Dependency Updates
  * Updated [`miekg/dns`](https://github.com/miekg/dns)
    from `v1.1.72` to `v1.1.73`.
  * Removed [`x/sync`](https://golang.org/x/sync)
    `v0.22.0`.
  * Removed [`x/mod`](https://golang.org/x/mod)
    `v0.39.0`.
  * Updated the [Android NDK](https://developer.android.com/ndk/)
    from `r30-beta2` to `r30-beta3` (actually `RC 1`).
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.6` to `v1.27.0`.

# v1.2.12 (2026-08-13 18:54:06)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.19.1` to `v1.19.2`.
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260703132444-5fdac2d16c16`
    to `v1.0.11-0.20260809081120-4f8e9056816a`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.40.0` to `v0.41.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.54.0` to `v0.55.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.57.0` to `v0.58.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.48.0` to `V0.49.0`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.5` to `v1.26.6`.

# v1.2.11 (2026-07-30 10:53:38)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.19.0` to `v1.19.1`.
  * Updated [`ulikunitz/xz`](https://github.com/ulikunitz/xz)
    from `v0.5.15` to `v0.5.16`.
  * Updated the [Android NDK](https://developer.android.com/ndk/)
    from `r30-beta1` to `r30-beta2`.

# v1.2.10 (2026-07-10 21:39:57)

* Dependency Updates
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.38.0` to `v0.40.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.46.0` to `v0.47.0`.
  * Updated [`x/sync`](https://golang.org/x/sync)
    from `v0.21.0` to `v0.22.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.44.0` to `v0.45.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.47.0` to `V0.48.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.53.0` to `v0.54.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.37.0` to `v0.38.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.56.0` to `v0.57.0`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.4` to `v1.26.5`.

# v1.2.9 (2026-07-04 09:10:53)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260606142053-9912b67606cf`
    to `v1.0.11-0.20260703132444-5fdac2d16c16`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.46.0` to `V0.47.0`.
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.6` to `v1.19.0`.
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.8.0` to `v0.8.1`.

# v1.2.8 (2026-06-24 07:57:33)

* Dependency Updates
  * Updated [`etcd/bbolt`](https://go.etcd.io/bbolt)
    from `v1.4.3` to `v1.5.0`.
* Code Quality & Maintenance
  * Updated `golangci-lint` rules for current git releases.

# v1.2.7 (2026-06-12 19:16:12)

* Dependency Updates
  * Updated [`hashicorp/mdns`](https://github.com/hashicorp/mdns)
    from `v1.0.6` to `v1.0.7`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.55.0` to `v0.56.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.45.0` to `v0.46.0`.

# v1.2.6 (2026-06-10 00:20:46)

* Documentation Updates
  * Regenerated project documentation only.

# v1.2.5 (2026-06-10 00:13:05)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260516140500-00f25b95f69b`
    to `v1.0.11-0.20260606142053-9912b67606cf`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.36.0` to `v0.37.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.45.0` to `v0.46.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.43.0` to `v0.44.0`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.37.0` to `v0.38.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.52.0` to `v0.53.0`.

# v1.2.4 (2026-06-03 22:22:01)

* Documentation Updates
  * Regenerated project documentation only.

# v1.2.3 (2026-06-03 22:17:11)

* New Features & Improvements
  * Added example configuration files for `fail2ban` and
    `logrotate` integration.
  * Added `--static-console-log` to write a single non-rotated and
    uncompressed console log to a single location that is reopened on
    `SIGHUP` (for use with external log rotation such as `logrotate`).
  * Changed the systemd sandboxing options to be more permissive.
* Dependency Updates
  * Updated [`uber/goleak`](https://go.uber.org/goleak)
    from `v1.3.1-0.20251210191316-2b7fd8a0d244`
    to `v1.3.1-0.20260602155401-5f791e3ef83b`.
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.3` to `v1.26.4`.

# v1.2.2 (2026-05-22 23:07:09)

* New Features & Improvements
  * Switched `--ssh-delay` to use a Go duration (*e.g.*, `5s`,
    `250ms`); raised the upper limit from `30s` to `1m`; added
    validation tests.
* Dependency Updates
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.54.0` to `v0.55.0`.

# v1.2.1 (2026-05-22 01:28:42)

* New Features & Improvements
  * Switched to using Go durations (*e.g.*, `5s`, `250ms`, `5m`) for
    specifying times and timeouts for `--db-time`, `--idle-max`,
    `--idle-def-max`, `--time-max`, and `--time-def-max`; added
    validation tests.
* Code Quality & Maintenance
  * Updated `golangci-lint` rules for v2.12.2 and later releases.
* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260505231352-18450ea2f1d4`
    to `v1.0.11-0.20260516140500-00f25b95f69b`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.44.0` to `v0.45.0`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.51.0` to `v0.52.0`.

# v1.2.0 (2026-05-12 15:38:46)

* New Features & Improvements
  * Fixed a potential panic in the `SIGUSR1` signal handler.
  * Renamed the `--no-filter` flag to `--filter` and inverted the
    default behavior so that link filtering of NULL characters is
    now disabled by default.
  * Fixed a potential panic in the SSH `pty-req` handler.
  * Suppressed a spurious "Unable to parse clean shutdown marker
    date" warning when initializing a new statistics database.
  * Hardened per-althost content lookups.
  * Pre-compiled regular expressions for improved performance.
  * Eliminated data races on console-logging state.
  * Changed the code to update peak user count atomically.
  * Improved serialization of writes to the TELNET target connections.
  * Made the SSH-channel reader Goroutine cancellation-aware on
    sends so it cannot leak or send on an unread channel after
    shutdown.
  * Eliminated potential data races when updating and reloading the
    blacklist and whitelist.
  * Made graceful shutdown wait for connections to fully tear down.
  * Fixed SSH handler by preventing it from sending a redundant second
    reply when rejecting SFTP requests.
  * Stopped holding the connections mutex during channel writes and
    SSH connection closes, so a slow or stuck peer no longer stalls
    the accept loop or other connection handlers.
  * Fixed a potential WaitGroup deadlock that could hang shutdown.
  * Fixed logging of some compression related error messages.
  * Eliminated data races on `lastActivityTime` (now an
    `atomic.Int64` of UnixNano) and on the connection's `channel`
    and `telnetConn` fields (writes now serialized through the
    connections mutex).
  * Renamed the proxy traffic stats labels from "Inbound"/"Outbound"
    to the direction-explicit "SSH to TELNET" and "TELNET to SSH"
    so the displayed totals are unambiguous.
  * Made graceful shutdown triggers consistent across all paths.
  * Unified mutex protection for `conn.telnetConn` reads and writes.
  * Hardened `pty-req` parsing against 32-bit integer overflow.
  * Tightened in-flight connection counter Add/defer pairing.
  * Eliminated data race on the user-triggered `iconv` toggle.
  * Replaced some magic numbers with descriptively named constants.
  * Logged a debug warning if the `gops` diagnostic agent fails to
    start.
  * Reduced mDNS shutdown-watcher Goroutines to a single one per
    announcement, instead of one per (interface, service) pair.
  * Cleaned up an mDNS interface-matching loop.
  * Fixed a Goroutine leak when a monitoring session's own SSH
    connection drops while the monitored connection is still active.
  * Eliminated data race on the monitor count in shared session
    status output.
  * Eliminated data races on per-connection terminal type, NAWS
    state, initial window size, and shared-session monitored flag.
  * Rejected port `0` in TELNET host:port specifications.
  * Made the in-flight connection count and the connections map
    reach zero in lockstep on session teardown.
  * Fixed status-display column sizing with very long database paths.
  * Fixed a possible bug reporting the status of the `iconv` flag.
  * Cleaned up partial compressed log output on compression failures.
  * Added a fallback for unknown compression levels so log
    rotation can never silently produce an uncompressed output.
  * Fixed a bug in the statistics calculations and prevent underflows.
  * Made console reload (`r`/`R`) report specifically which list is
    missing, and skip the reload when neither is configured.
  * Closed an SSH resource leak on early-rejection paths.
  * Sanitized SSH usernames and `pty-req` terminal types at capture
    time to prevent log injection and stop attacker-controlled IAC
    bytes from reaching the upstream TELNET server.
  * Eliminated data race on the per-connection TELNET target
    `host:port` (now stored atomically).
  * Stopped a slow shared-session monitor from stalling the live
    user's session by fanning out monitor channel writes with a
    one-second shared timeout.
  * Promoted the per-connection `monitoring` flag to `atomic.Bool`
    for consistency with the other connection flags.
  * Rejected second-and-later SSH session channels per connection
    so a malicious client cannot race two `handleSession` runs over
    the shared `channel`, log file, base path, and TELNET dial.
  * Streamed session logs into the compressor instead of slurping
    the whole file into memory, so very large logs no longer cause
    huge allocations during compression.
  * Hoisted the privileged-port capability check out of the
    per-listener Goroutine loop.
  * Closed a small race window in graceful shutdown where a
    connection being established at the moment of `SIGUSR1` could
    be killed mid-handshake.
  * Made the kill-all path always remove the connection from the
    active list, even when the underlying SSH handle is missing.
  * Moved the SSH banner reverse-DNS lookup off the session start
    path and into a background Goroutine so a slow resolver no
    longer adds up to a second of latency to every session.
  * Removed the dead per-connection `sshInTotal`/`sshOutTotal`
    fields and their writes; user-visible totals already came
    from the global directional counters.
  * Closed the slow monitor's SSH channel on per-write timeout
    so wedged monitors no longer accumulate Goroutines per
    forwarded chunk.
  * Made the `iconv` and Emacs-keymap toggles atomic so they
    cannot be clobbered by a concurrent read in the SSH input
    pump.
  * Promoted the per-connection `emacsKeymapEnabled` flag to
    `atomic.Bool`.
  * Doubled `0xFF` bytes on the SSH-to-TELNET data path so a
    user cannot inject forged TELNET commands by typing `IAC`
    sequences.
  * Doubled `0xFF` bytes inside the NAWS subnegotiation payload
    so window dimensions of `255`, `65280`, etc. no longer
    corrupt the TELNET stream.
  * Replaced the per-`window-change` Goroutine spawn with a
    single drain Goroutine and a latest-wins pending size, so
    a flooding client cannot pile up unbounded NAWS Goroutines.
  * Routed the post-negotiation initial NAWS through the same
    latest-wins path so a `window-change` racing TELNET option
    negotiation is no longer dropped or clobbered.
  * Fixed the `--db-perm` help text default value, which had
    been masked by a copy-paste setting `--log-perm` again.
  * Capped the TELNET subnegotiation buffer at 4 KiB so a fast
    hostile target cannot pump unbounded memory during option
    negotiation.
  * Made the menu `X` (Disconnect) command also cancel the
    session context and close the SSH connection so a
    non-cooperating client cannot leave the session pinned.
  * Sanitized the SSH username in the public-key validation
    log line so a malicious key-only client cannot inject
    forged log entries.
  * Held the console-log mutex across the `v` console command's
    full output-rebinding sequence so a concurrent midnight
    rollover cannot have its writer override silently reverted.
  * Collapsed `IAC IAC` correctly inside TELNET subnegotiation
    bodies so any future option that consumes the body sees
    the proper literal `0xFF`.
  * Updated the global outbound traffic counter from all three
    SSH-input flush paths so escape-sequence and disconnect
    flushes are no longer silently dropped from the lifetime
    statistics.
  * Hoisted the console-input buffered reader out of its loop
    so a quick paste of multi-line commands no longer drops
    every line after the first.
  * Wrapped the per-connection top-level and SSH request-loop
    Goroutines in a panic recovery helper so a malformed input
    can no longer take down the whole proxy.
  * Made the iconv TELNET decoder skip past `IAC IAC` inside
    subnegotiation bodies so a literal `0xFF` followed by
    `IAC SE`-like bytes no longer prematurely terminates the
    subnegotiation scan.
  * Made the session-ID and shareable-username generators
    panic on a `crypto/rand` failure instead of silently
    spinning on partially initialized buffers.
  * Made session log filename selection use `O_EXCL` and
    retry on collision so two sessions starting in the same
    second with the same ID can no longer interleave their
    log content.
  * Hardened `subsystem` SSH-request-payload parsing against
    a 32-bit integer overflow that could panic the proxy on
    a malicious client.
  * Created compressed log files honoring `--log-perm` instead
    of the default world-readable mode so rotated session
    logs no longer leak keystrokes to other local users.
  * Set a 30-second handshake deadline on accepted SSH
    connections so a peer that never speaks the version
    string can no longer pin a Goroutine indefinitely.
  * Added a 100ms write timeout on the kill-all path so a
    wedged client cannot stall the kill loop.
  * Made `abandonSSH` run as a deferred guard during the
    handshake-to-teardown window so a panic between
    `NewServerConn` success and full session setup can no
    longer leak the SSH connection.
  * Removed the unused `consoleInputActive` flag and its
    dead gate in the console input loop.
  * Pointed the truncated-listing hint at the correct console
    command and removed an extra `s` from the label.
  * Corrected the SSH "Other Errors/Disconnects" computation
    so accept errors are no longer subtracted from connection
    totals, monitor sessions are no longer double-counted, and
    rejected/delay-abandoned connections are no longer
    double-counted.
  * Reset the implicit universal-deny blacklist in
    whitelist-only mode on every reload instead of appending,
    so repeated reloads no longer pile up redundant rules.
  * Closed sockets immediately on the accept loop's success
    path during graceful shutdown so a flooding client cannot
    keep new handshake Goroutines spawning.
  * Made the proxy uptime display include the day component
    so a multi-day runtime is no longer reported as `1h0m0s`.
  * Guarded the per-session goodbye-rate computations against
    a sub-second link time so the displayed rate cannot be
    `+Inf`.
  * Added `O_EXCL` to compressed log file creation so a
    pre-existing symlink at the rotated-log path can no
    longer redirect rotated log writes.
  * Added an exponential delay (capped at 1 s) on listener
    accept errors so a sustained file-descriptor exhaustion
    no longer spins the accept loop at full CPU.
  * Tightened the per-connection cleanup-defer registration
    so it runs immediately after the in-flight counter is
    incremented and the connection is added to the map,
    closing a small panic window that could leak both.
  * Made `loggingWg.Add` and `loggingWg.Done` adjacent in
    the session log setup so an out-of-band panic between
    them can no longer block shutdown.
  * Made the invalid-share-username notice generic rather
    than echoing the typed username back to the SSH client.
  * Added panic recovery to the per-connection data-path
    Goroutines (NAWS sender, ctx watcher, SSH-to-TELNET pump,
    SSH byte reader, TELNET-to-SSH pump) so a panic on the
    data path can no longer crash the entire proxy.
  * Closed the raw connection on the no-RemoteAddr error
    path so a peer that produces a nil RemoteAddr no longer
    leaks a TCP socket.
  * Added panic recovery to the idle/time killer, the
    database updater, the console-log rollover checker, the
    monitor write fan-out, the inner monitor write Goroutine,
    and the monitor `Ctrl-]` reader so a panic on any of
    those paths cannot crash the proxy.
  * Made the monitor write inner Goroutine close its result
    channel on panic so a panic-during-write does not leave
    the outer fan-out blocked on the result.
  * Reordered the per-connection cleanup-defer so the flag
    that arms it is set strictly after the defer is
    registered, removing the last small panic window that
    could have leaked the in-flight counter and map entry.
  * Made the SSH-to-TELNET pump, SSH byte reader, and
    TELNET-to-SSH pump cancel the connection context on
    return so a panic on the data path tears the session
    down instead of silently leaking it.
  * Made compressed log file creation retry with a numeric
    suffix on collision, so a pre-existing target file no
    longer leaves the original log permanently on disk.
  * Wrapped the per-connection reverse-DNS lookup Goroutine
    in panic recovery so an unexpected resolver failure can
    no longer crash the proxy.
  * Restructured the console-log rotation routine to release
    the console-log mutex via `defer`, removing a deadlock
    that could occur if a panic interrupted the locked
    section.
  * Distinguished a panic-recovered monitor write from a
    successful write so a recurring panic in the SSH channel
    write no longer silently keeps the slow monitor open
    and spams the console with stack traces every chunk.
  * Refused to compress a session log whose source path is
    a symlink, narrowing a TOCTOU window in shared-host
    deployments.
  * Removed the redundant `O_TRUNC` flag from the new unique
    compressed file opener (it has no effect with `O_EXCL`).
  * Surfaced an alert log line when the idle/time killer,
    the database updater, or the console-log rollover
    checker stops unexpectedly (e.g., after a recovered
    panic), so an operator can tell that a service has been
    silently disabled.
  * Split the immediate-shutdown force-kill body off from
    the shutdown-signal close once, so an interrupt signal
    after a graceful shutdown was already in progress can
    still force-kill connections instead of being a no-op.
  * Moved the per-connection SSH connection close out of
    the connections-mutex critical section in the normal
    teardown path so a slow peer no longer serializes
    teardown of unrelated connections.
  * Released the connections mutex in the connection list
    command before writing rows to standard output so a
    wedged terminal cannot block other connection-mutex
    consumers.
  * Indexed the shareable-username lookup by a sibling map
    so `O(N)` linear scans during connection setup become
    `O(1)`.
  * Bounded the graceful-shutdown wait on the logging
    wait-group with a 30-second timeout so a wedged
    session cannot prevent the proxy from exiting.
  * Removed the unused `logFile` and `basePath` fields from
    the connection struct (their last reader was deleted in
    the 2025-07-13 logging-race fix).
  * Made the kill-connection, kill-all, and idle/time-killer
    paths also remove the entry from the shareable-username
    sibling map so a new connection cannot transiently
    attach as a monitor of a connection that was just killed.
  * Wrapped the console-input handler, the signal-dispatch
    Goroutine, the gops init Goroutine, the mDNS shutdown
    watcher, the abandon-SSH drain Goroutines, the per-listener
    accept Goroutine, and the shutdown-watchdog logging-wait
    Goroutine in panic recovery for consistency with the rest
    of the long-running Goroutines.
  * Surfaced an alert when the console-input handler stops
    unexpectedly so an operator can tell the interactive
    console has been disabled.
  * Grew the `listGoroutines` stack-dump buffer dynamically
    so a heavily loaded process is no longer truncated to
    the first 1 MiB of Goroutine output.
  * Promoted the per-session `sshIn`, `sshOut`, `telnetIn`,
    and `telnetOut` byte counters to `atomic.Uint64`,
    eliminating a 32-bit alignment dependency on the
    compiler's escape analysis.
  * Packed the per-connection initial PTY window dimensions
    into a single `atomic.Pointer[nawsSize]` so the post-negotiation
    read can never observe a torn width/height pair.
  * Packed the per-connection TELNET target host and port
    into a single `atomic.Pointer[targetEndpoint]` so the
    status display can never observe a torn host/port pair
    during alt-host transitions.
  * Skipped spawning the idle/time killer Goroutine entirely
    when no limits are configured, removing a spurious
    "stopped unexpectedly" alert at startup.
  * Restructured the signal-dispatch Goroutines so a panic
    inside a single signal handler no longer permanently
    disables signal delivery for the rest of the proxy's
    lifetime.
  * Added a 100ms write timeout on the single-connection
    kill path and on the idle/time killer's per-connection
    write so a wedged peer cannot stall those paths.
  * Added a one-second write timeout on the monitor session
    closing notice so a wedged monitor cannot stall its
    teardown.
  * Added panic recovery to the per-connection write
    Goroutines spawned by `immediateShutdown` and
    `killAllConnections`.
  * Bounds-clamped the Goroutine state-extraction slice in
    `listGoroutines` so an atypical `runtime.Stack` output
    cannot panic the console handler.
  * Eliminated a brief unlock window in shareable-username
    generation by moving the random-name + collision-check +
    map insert into a single critical section.
  * Held the console-input "stopped unexpectedly" alert when
    `gracefulShutdownMode` is set so an operator-initiated
    graceful shutdown followed by stdin EOF no longer
    produces a misleading alert.
  * Promoted the per-connection `totalMonitors` counter to
    `atomic.Uint64` for consistency with the rest of the
    atomic-counter sweep.
  * Moved the idle-and-time-killer log lines outside the
    connections-mutex critical section so a wedged terminal
    or filesystem stall cannot block the entire connections
    map during enforcement.
* Code Quality & Maintenance
  * Extended and corrected use of Local Variables blocks in various
    files for easier editing of the source code using GNU Emacs.
* Dependency Updates
  * Updated [`golang.org/x/sys`](https://golang.org/x/sys)
    from `v0.43.0` to `v0.44.0`.
  * Updated [`golang.org/x/text`](https://golang.org/x/text)
    from `v0.36.0` to `v0.37.0`.
  * Updated [`golang.org/x/term`](https://golang.org/x/term)
    from `v0.42.0` to `v0.43.0`.
  * Updated [`golang.org/x/crypto`](https://golang.org/x/crypto)
    from `v0.50.0` to `v0.51.0`.
  * Updated [`golang.org/x/net`](https://golang.org/x/net)
    from `v0.53.0` to `v0.54.0`.
  * Updated [`golang.org/x/tools`](https://golang.org/x/tools)
    from `v0.44.0` to `v0.45.0`.

# v1.1.15 (2026-05-07 19:36:24)

* Build System Improvements
  * Made `pvs-golang` optional when linting.

# v1.1.14 (2026-05-07 18:52:37)

* Build System Improvements
  * Integrated `pvs-golang` into the linting process and added a
    corresponding `make` target.
* Code Quality & Maintenance
  * Added `Local Variables` blocks to various files for easier editing
    of the source code using GNU Emacs.
* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.2` to `v1.26.3`.

# v1.1.13 (2026-05-06 01:21:54)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260504082836-ee87ca5ff3b6`
    to `v1.0.11-0.20260505231352-18450ea2f1d4`.

# v1.1.12 (2026-05-04 09:45:34)

* Code Quality & Maintenance
  * Improved code formatting across the project by conforming to
    current git `gofumpt -extra` and `golangci-lint` standards.
* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260305102058-3d32e71abc0b`
    to `v1.0.11-0.20260504082836-ee87ca5ff3b6`.

# v1.1.11 (2026-04-30 18:26:54)

* Code Quality & Maintenance
  * Improved mocking for the version reporting tests, added additional
    version reporting tests, and appeased all source code linters.
* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.5` to `v1.18.6`.

# v1.1.10 (2026-04-27 23:54:34)

* New Features & Improvements
  * Fixed the version reporting for released versions built without
    version control information present (*i.e.*, builds from the
    offline source code archive).

# v1.1.9 (2026-04-27 23:31:02)

* Documentation Updates
  * Regenerated project documentation only.

# v1.1.8 (2026-04-27 22:33:44)

* New Features & Improvements
  * Changed version reporting to more clearly identify non-release
    versions (appending the `-dev` suffix to these versions).

# v1.1.7 (2026-04-24 21:58:10)

* New Features & Improvements
  * Fixed TELNET NAWS updates and SSH user session deadlock, making
    updates fully asynchronous.
  * Hopefully fixed a bug that occasionally prevented the timeout
    logic from dropping long-running connections.
  * Improved reliability of TELNET negotiations with a more robust
    parser and improved timeout logic.
  * Fixed a hang during proxy shutdown by implementing non-blocking
    channel termination.
  * Added a check to guarantee the database is closed only after all
    background routines have stopped.
* Code Quality & Maintenance
  * Normalized code style to be more consistent across the codebase.
  * Improved log file handling to prevent hangs if a log file failed
    to open.
  * Improved robustness by adding proactive `nil` safety checks
    to `sendNaws` and `handleSession`.
  * Added additional defensive checking for `nil` channels.
* Documentation Updates
  * Made it clearer that the `string` argument accepted by the
    `--telnet-host` and `--alt-host` options can be a path to
    a socket file as well as a host:port combo.
* Build System Improvements
  * Simplified shell commands in the cross-compilation shell scripts
    by replacing `true` with the colon shell builtin.
  * Implemented a workaround for an Apple Xcode-specific `make v3.81`
    bug affecting the `lint` `make` target.

# v1.1.6 (2026-04-18 18:17:13)

* New Features & Improvements
  * Fixed a bug in offline builds by not clearing the `.version` file
    in `distclean` `make` target.

# v1.1.5 (2026-04-18 18:05:00)

* CI/CD Updates
  * Fixed a bug generating the git commit details for offline version
    information introduced in the last release.

# v1.1.4 (2026-04-18 17:50:34)

* CI/CD Updates
  * Added the actual git commit text details to the offline version
    information (rather than just "release").

# v1.1.3 (2026-04-18 17:39:04)

* New Features & Improvements
  * Enhanced `gops` diagnostic agent management to ensure clean
    shutdowns across all panic paths.
  * Extended version display routines to support offline builds.
* CI/CD Updates
  * Added version information to the offline source code archive.

# v1.1.2 (2026-04-17 17:52:10)

* CI/CD Updates
  * Replaced the GitLab CI/CD installation of the `libarchive-tools`
    Alpine package with the `unzip` package.
  * Fixed a bug in the GitLab CI/CD pipeline for Android
    cross-compilation by using the InfoZip `unzip` utility
    (instead of `bsdtar`) to extract the Android NDK archive
    so file permissions are properly preserved.

# v1.1.1 (2026-04-17 17:19:21)

* New Features & Improvements
  * Applied numerous style and quality enhancements throughout the
    codebase.
  * Added a new `CHANGELOG.md` file detailing the changes in each
    released version of the software.
* Build System Improvements
  * Integrated a new `coverage` `make` target into the standard
    linting and static analysis workflow.
  * Enhanced the documentation generation process in the `Makefile`
    to automatically redact the `-X:nodwarf5` compiler version
    extension, if present, from the generated help text.
* CI/CD Updates
  * Replaced the GitLab CI/CD installation of the `lzip` Alpine
    package with the `libarchive-tools` package (which provides the
    `bsdtar` utility).
  * Optimized the GitLab CI/CD pipeline for Android cross-compilation
    by migrating to the official Google-provided URL for the
    Android NDK distribution and utilizing `bsdtar` for
    streaming extraction.

# v1.1.0 (2026-04-14 13:23:01)

* New Features & Improvements
  * Updated command-line flag descriptions for `--compress-level` and
    `--log-dir-perm` to be more concise and consistent.
  * Transposed the example octal permissions for `--log-dir-perm`
    from "`755`, `750`" to "`750`, `755`" to align with the default
    value of `750`.
  * Standardized error messages for `--console-log`, `--compress-algo`,
    and `--compress-level` by changing "Invalid" to "Illegal" for
    better consistency.

# v1.0.59 (2026-04-14 07:08:47)

* Documentation Updates
  * Fix incorrect Emacs key remapping table `PgUp`/`PgDn` details.
* Build System Improvements
  * Updated the `clean` `make` target in the `Makefile` to suppress
    unnecessary error output and improve the robustness of the cleanup
    process.

# v1.0.58 (2026-04-14 05:57:24)

* Build System & Tooling Improvements
  * Significantly improved `Makefile` clarity by reorganizing variables
    and reducing long lines.
  * Moved Go template for dependency version checking to `GOLIST_TMPL`
    variable to improve maintainability.
  * Added a fallback mechanism to the `clean` `make` target in
    the `Makefile` to try using `-mod=readonly` if the default
    `go clean` operation fails.
* Dependency Management
  * Reorganized `go.mod` to explicitly separate direct, indirect,
    and test dependencies.
* CI/CD Updates
  * Optimized the GitLab CI/CD pipeline by removing the unnecessary
    installation of Perl.

# v1.0.57 (2026-04-14 02:32:25)

* Build System & Tooling Improvements
  * Replaced Perl scripts with Awk scripts for documentation rebuilds.
* Installation & Usage Documentation Updates
  * Added detailed documentation for system-wide installations using
    `make install` and `make install-strip`, including information
    on `PREFIX` and `DESTDIR` environment variables.
  * Improved the `go install` documentation to recommend using
    `env GOTOOLCHAIN=auto` for a more robust installation experience.
  * Refined the explanation of how TELNET target-specific banner files
    are served when using the `--alt-host` functionality.
* Markdown and Formatting
  * Normalized punctuation, spacing, and Markdown formatting throughout
    the documentation to improve consistency and readability.
  * Added explicit code blocks for installation examples to better
    guide users.

# v1.0.56 (2026-04-13 21:55:15)

* Build System Improvements
  * Enhanced the documentation generation process to automatically
    include the actual list of supported character maps for the
    `--iconv` flag.
  * Improved Awk detection in the `Makefile`.
  * Improved the `clean` `make` target in the `Makefile` to remove
    new temporary documentation build artifacts.
  * Updated `.gitignore` to exclude new temporary documentation
    build files.
* Documentation Improvements
  * Refined the visual layout of the documentation by categorizing
    the `--iconv` option details into clear bullet points.
  * Improved clarity in the description of the `--no-filter` option,
    emphasizing its requirement for ZMODEM and other `NULL`-terminated
    packet protocols.

# v1.0.55 (2026-04-13 20:13:17)

* CLI & Usage Refinements
  * Updated the description for the `--no-banner` flag to be more
    explicit ("Disable the user SSH connection banner").
  * Improved the documentation for whitelist and blacklist file formats
    to clarify that they should contain "one item per line."
* Build System Improvements
  * Enhanced the documentation generation process in the `Makefile`
    to automatically redact the full local path of the binary from
    the generated help text.
* Testing Improvements
  * Refined the implementation of `TestNaturalLess` in `main_test.go`
    for better formatting and readability.

# v1.0.54 (2026-04-09 22:09:16)

* Dependency Updates
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.43.0` to `v0.44.0`.

# v1.0.53 (2026-04-09 19:55:05)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.49.0` to `v0.50.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.41.0` to `v0.42.0`.
  * Updated [`x/text`](https://golang.org/x/text)
    from `v0.35.0` to `v0.36.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.34.0` to `v0.35.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.52.0` to `v0.53.0`.

# v1.0.52 (2026-04-08 20:10:45)

* Dependency Updates
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.42.0` to `v0.43.0`.

# v1.0.51 (2026-04-08 00:34:57)

* New Features & Improvements
  * Natural Sort Ordering: Implemented a new natural sort algorithm
    for ordering character map lists and TELNET target routes,
    ensuring that strings containing numbers are sorted logically
    (e.g., "`ISO 8859-2`" comes before "`ISO 8859-10`").
  * Enhanced Character Map Matching: Significantly improved the
    `--iconv` character map name matching logic. It now supports more
    flexible input by normalizing case, spaces, dashes, underscores,
    and common abbreviations like "`CP`" for "`Code Page`", "`Win`"
    for "`Windows`", and "`Mac`" for "`Macintosh`".
* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.1` to `v1.26.2`.
  * Updated
    [`libcap/cap`](https://kernel.org/pub/linux/libs/security/libcap/cap)
    from `v1.2.77` to `v1.2.78`.
  * Updated
    [`libcap/psx`](https://kernel.org/pub/linux/libs/security/libcap/psx)
    from `v1.2.77` to `v1.2.78`.
* Testing Improvements
  * Added test cases for the new natural sort algorithm, including
    scenarios for mixed alphanumeric strings and standard character
    map names.
  * Expanded tests for character map lookup to verify the improved
    normalization and fuzzy matching logic.

# v1.0.50 (2026-04-03 15:39:58)

* Documentation Improvements
  * Added detailed descriptions for the `--iconv` option, explaining
    its use for character map conversion of TELNET text to UTF-8.
  * Added documentation for the new `--no-filter` option, which
    disables the stripping of `NULL` characters.
  * Updated the user control menu documentation to include the new `C`
    command, which toggles character set conversion during a session.

# v1.0.49 (2026-04-02 21:10:44)

* New Features & Improvements
  * New CLI Option `--no-menu`: Added a new command-line flag to
    disable the SSH `Control-]` user menu, allowing for more
    restricted session configurations.
  * New CLI Option `--iconv`: Added a new command-line flag to
    enable conversion of legacy character maps to UTF-8.
* Interactive Menu Enhancements
  * Added the `C` command to the user control menu to allow users to
    toggle character map conversion (if enabled via `--iconv`)
    during a session.
  * Added status reporting for character map conversion to
    the `S` (Show Status) menu option.
  * Fixed bugs in the output alignment of the user control menu and
    improved connection statistics output.
* CI/CD Updates
  * Updated the Android build pipeline to use Android NDK `r30-beta1`
    (updated from `r29`).
* Testing Improvements
  * Added `TestFindCharmap` to verify the character map name
    normalization and fuzzy lookup logic.
  * Improved unit test parallelization and linting compatibility
    across several test functions.

# v1.0.48 (2026-03-30 23:15:01)

* New Features & Improvements
  * New CLI Option `--no-filter`: Added a new command-line flag to
    disable the automatic stripping of `NULL` characters from the
    TELNET data stream.
* Code Quality & Maintenance
  * Updated linting suppressions to align with the latest
    `golangci-lint` rules.

# v1.0.47 (2026-03-21 19:44:51)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.4` to `v1.18.5`.

# v1.0.46 (2026-03-19 21:00:31)

* Dependency Updates
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.42.0` to `v0.43.0`.

# v1.0.45 (2026-03-12 02:17:28)

* Dependency Updates
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.51.0` to `v0.52.0`.

# v1.0.44 (2026-03-11 23:41:02)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.48.0` to `v0.49.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.40.0` to `v0.41.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.33.0` to `v0.34.0`.

# v1.0.43 (2026-03-08 16:50:03)

* Dependency Updates
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.41.0` to `v0.42.0`.
  * Updated [`x/sync`](https://golang.org/x/sync)
    from `v0.19.0` to `v0.20.0`.

# v1.0.42 (2026-03-06 02:09:21)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.26.0` to `v1.26.1`.

# v1.0.41 (2026-03-05 16:37:33)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20260110151513-b85eb9e15911`
    to `v1.0.11-0.20260305102058-3d32e71abc0b`.

# v1.0.40 (2026-03-04 21:04:26)

* New Features & Improvements
  * Added missing newline in `main.go` for better code readability.
  * Improved linter compliance between multiple versions by adding
    `nolintlint` to various `nolint` directives.
  * Refined timeout logic in `main.go` for better precision.

# v1.0.39 (2026-02-26 03:06:28)

* New Features & Improvements
  * Migrated inline `gosec` exceptions to standard `golangci-lint`
    syntax in `utf8.go`.
* Dependency Updates
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.50.0` to `v0.51.0`.

# v1.0.38 (2026-02-24 01:21:27)

* New Features & Improvements
  * Added `--idle-def-max` and `--time-def-max` flags to set
    a connection timeout applied only for the default TELNET target.
  * Improved configuration display to show both global and
    default-only timeouts.
  * Added validation to ensure effective idle timeouts are not
    greater than or equal to total connection timeouts.
  * Improved linter compliance between multiple versions by
    adding `nolintlint` to various `nolint` directives.

# v1.0.37 (2026-02-16 11:30:07)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.7` to `v1.26.0`.
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.3` to `v1.18.4`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.47.0` to `v0.48.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.32.0` to `v0.33.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.49.0` to `v0.50.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.40.0` to `v0.41.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.39.0` to `v0.40.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.41.0` to `v0.42.0`.

# v1.0.36 (2026-02-07 00:38:55)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.6` to `v1.25.7`.
  * Updated [`miekg/dns`](https://github.com/miekg/dns)
    from `v1.1.70` to `v1.1.72`.
* Build System Improvements
  * Updated `.golangci.yml` configuration.
  * Added `nolint:unqueryvet` directives to database bucket access in
    `database_common.go` to satisfy newer `golangci-lint` versions.

# v1.0.35 (2026-01-16 15:36:20)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.2` to `v1.18.3`.

# v1.0.34 (2026-01-15 19:36:49)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.5` to `v1.25.6`.

# v1.0.33 (2026-01-12 21:11:03)

* Dependency Updates
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.40.0` to `v0.41.0`.

# v1.0.32 (2026-01-12 17:47:10)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.46.0` to `v0.47.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.48.0` to `v0.49.0`.

# v1.0.31 (2026-01-10 16:30:07)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.11-0.20251007101450-6fcfbc9910e1`
    to `v1.0.11-0.20260110151513-b85eb9e15911`.
* Build System Improvements
  * Updated `Makefile` to clear the `goimports` cache before
    running `gopls` linting checks, avoiding a possible warning.

# v1.0.30 (2026-01-09 21:03:57)

* Dependency Updates
  * Updated [`miekg/dns`](https://github.com/miekg/dns)
    from `v1.1.69` to `v1.1.70`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.31.0` to `v0.32.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.38.0` to `v0.39.0`.

# v1.0.29 (2026-01-08 13:04:12)

* Code Improvements
  * Normalized code style by adding missing whitespace in `main.go`.
* Dependency Updates
  * Updated [`google/gops`](https://github.com/google/gops)
    from `v0.3.29-0.20250514124927-a2d8f7790eac` to the
    final `v0.3.29` release.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.39.0` to `v0.40.0`.

# v1.0.28 (2026-01-08 00:12:35)

* New Features & Improvements
  * Improved performance and memory efficiency by pre-allocating data
    buffers in the TELNET negotiation logic.
* Build System Improvements
  * Updated `.update-deps.sh` to optimize dependency update order.
  * Updated `.gitignore` to exclude additional temporary and
    output files.

# v1.0.27 (2025-12-23 07:29:21)

* CI/CD Updates
  * Improved packaging and archiving of source code in
    GitLab the CI/CD pipeline.

# v1.0.26 (2025-12-23 07:06:20)

* Documentation Updates
  * Regenerated project documentation only.

# v1.0.25 (2025-12-23 06:58:54)

* Build System Improvements
  * Updated scripts to respect `GOPROXY` from the user environment.
  * Updated scripts to use the `DIRECT` variable to control Go
    proxy use, and no longer prioritizing direct module downloads
    by default.
  * Added `sstrip` an alias for `strip` `make` target in
    the `Makefile`.
  * Fixed a bug on illumos for the `strip` `make` target by not
    stripping the program using the illumos `strip` tool (due to
    a known bug that corrupts Go binaries).
  * Updated the `strip` `make` target to use the
    [`sstrip`](https://git.sr.ht/~breadbox/ELFkickers) tool
    if available.
  * Updated the `Makefile` to only cleanup a `vendor` directory when
    using the `distclean` `make` target, and only when the `.git`
    directory exists.
  * Updated `.gitignore` to include core files and the
    `vendor` directory.
* CI/CD Updates
  * Deactivated the Python `venv` after linting and fixed `tar`
    path exclusions.
  * Added new `proxy.src.tar.gz` source archive
    ([vendoring](https://go.dev/ref/mod#vendoring) all modules)
    to [GitLab Pages deployment](https://dps8m.gitlab.io/proxy/).
  * Ensured proper `GOPROXY` variable is set in the
    GitLab CI/CD environment.

# v1.0.24 (2025-12-15 22:58:19)

* New Features & Improvements
  * Fixed crash on 32-bit ARM devices (caused by atomic alignment
    issues) by reordering struct fields.

# v1.0.23 (2025-12-11 20:35:16)

* New Features & Improvements
  * Updated version trimming logic to use `strings.Cut()`.

# v1.0.22 (2025-12-11 20:08:25)

* Dependency Updates
  * Updated [`miekg/dns`](https://github.com/miekg/dns)
    from `v1.1.68` to `v1.1.69`.
  * Updated [`uber/goleak`](https://go.uber.org/goleak)
    from `v1.3.1-0.20241121203838-4ff5fa6529ee`
    to `v1.3.1-0.20251210191316-2b7fd8a0d244`.

# v1.0.21 (2025-12-09 00:40:28)

* Dependency Updates
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.39.0` to `v0.40.0`.

# v1.0.20 (2025-12-08 22:57:38)

* Dependency Updates
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.47.0` to `v0.48.0`.

# v1.0.19 (2025-12-08 21:57:23)

* New Features & Improvements
  * Improved robustness of SSH session handling by adding explicit
    checks for `nil` connections and contexts.
  * Improved safety of connection log generation routines when
    handling missing address information.

# v1.0.18 (2025-12-08 21:01:18)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.45.0` to `v0.46.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.37.0` to `v0.38.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.30.0` to `v0.31.0`.

# v1.0.17 (2025-12-08 15:54:15)

* Dependency Updates
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.38.0` to `v0.39.0`.
  * Updated [`x/sync`](https://golang.org/x/sync)
    from `v0.18.0` to `v0.19.0`.

# v1.0.16 (2025-12-03 18:51:57)

* Documentation Updates
  * Regenerated project documentation only.

# v1.0.15 (2025-12-02 17:05:35)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.4` to `v1.25.5`.

# v1.0.14 (2025-12-01 10:41:09)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.1` to `v1.18.2`.
* New Features & Improvements
  * Added `--keymap` option for enabling Emacs keymapping mode
    by default.
  * Applied minor formatting adjustments in `main.go`.

# v1.0.13 (2025-11-25 03:01:17)

* New Features & Improvements
  * Refactored code by consolidating all version identification and
    printing functions to a dedicated file.
  * Removed unused IEC size constants from the `main` package.
* Build System Improvements
  * Added Emacs-style backup file patterns to the
    `.gitignore` configuration.
  * Included an Emacs local variables block in the
    documentation template.

# v1.0.12 (2025-11-21 19:26:03)

* Dependency Updates
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.7.3` to `v0.8.0`.

# v1.0.11 (2025-11-21 05:06:15)

* New Features & Improvements
  * Improved help output by clearly indicating the required argument
    types for all command-line flags.

# v1.0.10 (2025-11-21 02:40:44)

* New Features & Improvements
  * Corrected the help text for the `--ssh-addr` argument by changing
    the text "strings" to just "string".
  * Improved the formatting of help output by adding missing spaces.
* Build System Improvements
  * Enabled the `color` and `trace` options of the `govulncheck`
    linting tool.

# v1.0.9 (2025-11-19 20:10:23)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.44.0` to `v0.45.0`.

# v1.0.8 (2025-11-18 08:39:27)

* Dependency Updates
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.7.2` to `v0.7.3`.

# v1.0.7 (2025-11-15 18:32:35)

* New Features & Improvements
  * Added support for detecting launches from FAR, Double Commander,
    and Total Commander on Microsoft Windows.
  * Normalized code style in the mDNS announcement logic.

# v1.0.6 (2025-11-13 04:42:55)

* Dependency Updates
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.38.0` to `v0.39.0`.

# v1.0.5 (2025-11-12 19:15:58)

* New Features & Improvements
  * Prevented new SSH session requests if the session is
    already active.

# v1.0.4 (2025-11-12 01:40:49)

* Build System Improvements
  * Added `proxy.exe` to the `.gitignore` file.
  * Improved the linting setup script support for Microsoft Windows
    including Cygwin support.
  * Updated the linting setup script to provide sane defaults
    for `GOPATH` and `GOEXE`.
  * Refactored variable names in the linting setup script
    for clarity.
  * Refined exported environment variables in the dependency
    update script.

# v1.0.3 (2025-11-11 23:48:18)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.43.0` to `v0.44.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.46.0` to `v0.47.0`.

# v1.0.2 (2025-11-11 17:11:17)

* New Features & Improvements
  * Refined code style in the version reporting functionality.
* Dependency Updates
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.36.0` to `v0.37.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.29.0` to `v0.30.0`.

# v1.0.1 (2025-11-10 20:36:34)

* Build System Improvements
  * Added Emacs local variables configuration block to the `Makefile`.
  * Appeased linters for Microsoft Windows-specific code paths and
    improved the `trap_windows.go` error handling logic.
  * Implemented a workaround for an Apple Xcode-specific `make v3.81`
    bug affecting the `nilaway` and `revive` `make` targets.
  * Appeased `gofumpt` by adjusting variable declaration
    in `trap_darwin.go`.
* Code Quality Improvements
  * Ensured `CloseHandle` is deferred with error suppression
    in `trap_windows.go`.
  * Added a `nil` check for `parentInfo` in `trap_darwin.go`.
  * Pre-allocated `commBytes` in `trap_darwin.go` to fix
    linter warnings.
  * Removed unnecessary byte conversions in `trap_darwin.go`.
  * Fixed a typo related to variable declarations in `trap_darwin.go`.
  * Refactored `unix.MAXCOMLEN` into constant `MAXCOMLEN`
    in `trap_darwin.go`.
  * Ensured consistent formatting of anonymous functions
    in `version.go`.

# v1.0.0 (2025-11-10 02:13:27)

* Documentation Updates
  * Regenerated project documentation only.

# v0.1.69 (2025-11-08 13:21:34)

* Dependency Updates
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.37.0` to `v0.38.0`.
  * Updated [`x/sync`](https://golang.org/x/sync)
    from `v0.17.0` to `v0.18.0`.

# v0.1.68 (2025-11-08 02:53:28)

* CI/CD Updates
  * Added support for GitLab and GitHub `CODEOWNERS`.

# v0.1.67 (2025-11-07 23:40:53)

* Build System Improvements
  * Added a lint check to verify that the top-level `LICENSE`
    file exactly matches `LICENSES/MIT.txt`.
* Documentation Updates
  * Updated the list of required development tools to include
    the POSIX.1 `diff` utility.

# v0.1.66 (2025-11-07 18:10:22)

* CI/CD Updates
  * Updated the GitLab CI/CD configuration to call `pigz` with
    compression level `9` (instead of Zopfli).
* Build System Improvements
  * Modified the linter setup script to support the `VERBOSE`
    environment variable for controlling installation output.
  * Added the installation of `gotags` and `gogtags` tag generators
    to the linter setup script.
  * Enhanced the linter setup script to use the configured
    `GO` variable for all tool installations.

# v0.1.65 (2025-11-06 13:14:53)

* New Features & Improvements
  * Switched to unsigned integers for certificate sizes
    and connection timeouts.
  * Added validation to ensure connection timeout values
    remain within safe ranges.
* Build System Improvements
  * Updated the `.gitignore` file to exclude more output files.

# v0.1.64 (2025-11-05 20:08:31)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.3` to `v1.25.4`.

# v0.1.63 (2025-11-04 10:20:34)

* New Features & Improvements
  * Added `--cert-rsa-bits` and `--cert-ecdsa-bits` command-line flags
    to allow users to specify key sizes for RSA and ECDSA host
    key generation.
  * Updated host key generation logging routines to include the sizes
    of the generated keys.

# v0.1.62 (2025-11-04 04:28:21)

* Build System Improvements
  * Enabled symbol tables and DWARF information in pre-compiled
    release binaries by removing `-s` and `-w` linker flags.
* Testing Improvements
  * Integrated the upstream Google `deadcode` linter.
  * Added automated installation of `deadcode` linter in the lint
    setup script.
  * Added `deadcode` `make` target to the `Makefile` for manual
    and CI/CD usage.

# v0.1.61 (2025-11-03 03:05:11)

* New Features & Improvements
  * Implemented numerous defensive `nil`-checks for connection
    handling, mDNS listener addresses, and command-line arguments,
    as suggested by NilAway.
  * Added a `pflag_mustLookup` helper function to safely handle flag
    lookups while preventing potential `nil` pointer dereferences.
  * Normalized `fmt.Errorf` call formatting across the codebase for
    better consistency and readability.
* Testing Improvements
  * Integrated the NilAway static analysis tool into the linting suite
    for enhanced `nil`-safety verification.
  * Added the `wsl_v5` linter to the project and addressed identified
    style issues.
  * Adjusted `revive` linter configuration and addressed various
    linting findings.
  * Updated the lint setup script to automatically install and
    configure the new linters.

# v0.1.60 (2025-11-02 03:22:11)

* New Features & Improvements
  * Enhanced error reporting across the database, host key generation,
    connection dialing, and logging modules (wrapping all returned
    errors with contextual information), as suggested by `wrapcheck`.
* Testing Improvements
  * Enabled the `depguard` linter in the static analysis configuration
    to restrict imports and explicitly deny usage of the deprecated
    `io/ioutil` package.
  * Enabled the `wrapcheck` linter to ensure all error returns from
    external packages are properly wrapped.

# v0.1.59 (2025-11-01 14:44:40)

* New Features & Improvements
  * Updated error messages in the menu selection handler.
  * Optimized performance by replacing string formatting with direct
    string concatenation and formatting functions in logging
    and configuration display paths.
  * Added a missing newline in the Unix signal handling initialization
    for improved code readability.
* Testing Improvements
  * Enabled the `perfsprint` linter in the static analysis
    configuration and addressed all findings across the codebase.
  * Added `nolint` directives to suppress specific false positives in
    the UTF-8 handling logic.
* Build System Improvements
  * Adjusted the `GOPROXY` settings in the dependency update script.

# v0.1.58 (2025-10-31 14:26:05)

* New Features & Improvements
  * Implemented new Linux-specific detection mechanisms to identify
    when the application is launched from native Linux
    GUI environments.
  * Added an explicit warning message to notify Linux users when the
    application is started from a file manager rather than a terminal.
  * Expanded the list of recognized Linux GUI launchers to include
    common desktop environments and file managers.
* CI/CD Updates
  * Updated the GitLab CI/CD configuration to use Zopfli compression
    via `pigz -11` for release assets.

# v0.1.57 (2025-10-31 08:22:01)

* Build System Improvements
  * Simplified the Android cross-compilation script by removing
    redundant cleanup operations and stale code.
  * Updated the cross-compilation helper scripts to dynamically
    determine the Go toolchain version to use from the `go.mod` file.
  * Added the Android cross-compilation script to be checked by the
    `shfmt` and ShellCheck linters.
* Documentation Updates
  * Updated the `socat` integration example in the documentation to
    utilize UNIX domain sockets.
  * Added a hyperlink to the `socat` home page.

# v0.1.56 (2025-10-31 00:44:14)

* CI/CD Updates
  * Optimized the GitLab CI/CD pipeline by caching the primary binary
    during cross-compilation to prevent redundant builds and avoid
    "dirty" version markers.

# v0.1.55 (2025-10-31 00:30:29)

* CI/CD Updates
  * Rebuilt the proxy binary during the deployment process to ensure
    correct version information on
    the [download web page](https://dps8m.gitlab.io/proxy/).
  * Removed redundant debugging code from the pipeline configuration.

# v0.1.54 (2025-10-31 00:14:28)

* CI/CD Updates
  * Corrected a bug preventing proper movement of Android build
    artifacts to the public directory in the GitLab CI/CD pipeline.

# v0.1.53 (2025-10-31 00:04:01)

* CI/CD Updates
  * Added Alpine `bash` and `gcompat` packages to the
    GitLab CI/CD environment.
  * Updated the Android cross-compilation process in GitLab CI/CD
    to explicitly pass `pdpmake` in the `MAKE` environment variable.

# v0.1.52 (2025-10-30 23:52:31)

* CI/CD Updates
  * Added a new Android cross-compilation job to the
    GitLab CI/CD pipeline.
  * Added `lzip`, `tar`, and the Android NDK to the GitLab CI/CD
    environment to facilitate Android CI/CD builds.
* Build System Improvements
  * Added a new `.cross-android.sh` script to automate Android
    cross-compilation using the Android NDK.
  * Modified the `.cross.sh` script to exclude Android targets and
    refer users to the new `.cross-android.sh` script.
  * Updated the `Makefile` to be more POSIX-compliant and allowed
    overriding `GOTOOLCHAIN` and `CGO_ENABLED` variables.
* Testing Improvements
  * Enabled the `ireturn` linter in the static analysis configuration
    and addressed its findings.
* New Features & Improvements
  * Improved the console warning message for GUI launches on Linux to
    specifically mention not using a file manager.
  * Updated the `.gitignore` file to exclude
    Android-specific artifacts.

# v0.1.51 (2025-10-29 00:59:22)

* New Features & Improvements
  * Implemented support for connecting to TELNET targets over UNIX
    domain sockets.
  * Added sanitization of non-ASCII characters from system error
    messages prior to transmitting them to connected clients, and
    a new `--no-sanitize` option to disable this new behavior.
  * Enhanced connection handling by ensuring all TCP connections
    utilize the `NoDelay` option.
  * Updated the console warning for GUI launches to appear after the
    help text for better visibility.
  * Standardized all spelling to American English conventions.
  * Improved connection termination logic by removing redundant
    mutex locking.
  * Enhanced error logging for failed TELNET target connections with
    better contextual information.
* Testing Improvements
  * Refactored code structure to satisfy the `noinlineerr` linter.
  * Applied `ireturn` linter compliance to key loading functions.
* Build System Improvements
  * Updated the dependency maintenance script to prioritize direct
    module downloads over the proxy.
  * Code cleanup for improved readability.

# v0.1.50 (2025-10-27 11:33:48)

* Build System Improvements
  * Improved the console output messages for the `scspell`
    and `scspell-fix` `make` targets.

# v0.1.49 (2025-10-27 07:09:53)

* New Features & Improvements
  * Added a new `--no-console` command-line argument to completely
    disable the interactive admin console.
* Build System Improvements
  * Improved build reliability on macOS by explicitly calling
    the external `printf` utility (known to properly handle
    Unicode output).

# v0.1.48 (2025-10-26 21:39:42)

* New Features & Improvements
  * Applied various minor style and whitespace adjustments to enhance
    code consistency and readability.
* Dependency Updates
  * Updated
    [`libcap/cap`](https://kernel.org/pub/linux/libs/security/libcap/cap)
    from `v1.2.76` to `v1.2.77`.
  * Updated
    [`libcap/psx`](https://kernel.org/pub/linux/libs/security/libcap/psx)
    from `v1.2.76` to `v1.2.77`.

# v0.1.47 (2025-10-26 14:27:34)

* Documentation Updates
  * Added information about source code tag generation using the
    `gogtags`, `gotags`, and `universal-ctags` tools to the
    project documentation.

# v0.1.46 (2025-10-26 14:09:52)

* New Features & Improvements
  * Implemented detection for GUI-based launches on Microsoft Windows,
    Apple macOS, and Linux to prevent accidental execution outside of
    a terminal.
  * Added a prompt to wait for the Enter key to be pressed when a GUI
    launch is detected before exiting the application.
  * Refactored signal handling logic into platform-specific files
    for better maintainability.
  * Extended the `.gitignore` file to include IBM OS/400 specific
    build artifacts.
* Documentation Updates
  * Updated the help and usage information output to include the
    project home page and bug reporting URL.
* Dependency Updates
  * Promoted [`x/sys`](https://golang.org/x/sys) from an indirect to
    a direct dependency at version `v0.37.0`.

# v0.1.45 (2025-10-23 07:07:35)

* New Features & Improvements
  * Improved grammatical clarity, corrected typographical errors,
    and added hyperlinks in the project documentation.

# v0.1.44 (2025-10-23 06:34:42)

* New Features & Improvements
  * Corrected typographical and grammatical errors in
    the documentation.

# v0.1.43 (2025-10-23 06:32:02)

* CI/CD Updates
  * Eliminated the `coreutils` package dependency by removing the
    use of the `stdbuf` command in the GitLab CI/CD configuration.

# v0.1.42 (2025-10-23 02:34:18)

* CI/CD Updates
  * Added the `coreutils` package to the GitLab CI/CD Alpine build
    environment (to provide the `stdbuf` utility).
  * Utilized `stdbuf` to ensure line-buffered output for several
    build and test commands.
  * Corrected quoting for the `PATH` environment variable in
    the GitLab CI/CD configuration.
  * Removed redundant Go telemetry reconfiguration from the CI
    build scripts.

# v0.1.41 (2025-10-23 02:21:06)

* CI/CD Updates
  * Updated GitLab CI/CD configuration to address YAML style
    and syntax issues.

# v0.1.40 (2025-10-23 02:17:42)

* CI/CD Updates
  * Added the `!usr-merge-nag` Alpine meta-package to the
    GitLab CI/CD environment and ensured any error output is
    redirected to `/dev/null`.
* Build System Improvements
  * Simplified shell commands in the `systemd` service file by
    replacing `true` with the colon shell builtin.

# v0.1.39 (2025-10-23 02:01:05)

* Documentation Updates
  * Regenerated project documentation only.

# v0.1.38 (2025-10-23 01:57:00)

* CI/CD Updates
  * Updated the GitLab CI/CD configuration to use the linter setup
    script (instead of explicit installation commands).

# v0.1.37 (2025-10-23 00:17:06)

* Documentation Updates
  * Added `gopls` to the list of required development tools.

# v0.1.36 (2025-10-22 21:48:45)

* New Features & Improvements
  * Reformatted help output to maintain consistent indentation
    and style after updating to latest `pflag` dependency.
  * Improved version reporting of the `pflag` dependency to show more
    human-readable version information.
* Build System Improvements
  * Updated dependency update script to track the `pflag`
    master branch.
* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.10` to `v1.0.11-0.20251007101450-6fcfbc9910e1`.
* Internal Improvements
  * Adjusted code in `main.go` to satisfy new linter requirements for
    unchecked return values.

# v0.1.35 (2025-10-22 18:35:49)

* Internal Improvements
  * Simplified function signatures and improved code
    formatting across the project via `gofumpt -s`.
  * Adjusted whitespace and comments to improve source
    code readability.

# v0.1.34 (2025-10-21 04:48:25)

* Miscellaneous Improvements
  * Fixed a typo in the `systemd` service file comments.

# v0.1.33 (2025-10-21 04:33:42)

* Build System Improvements
  * Integrated `gopls` into the linting process and added a
    corresponding `make` target.
  * Updated the lint setup script to install the
    `gopls` and `govulncheck` linters.
* Internal Improvements
  * Modernized conditional logic in IBM AIX-specific signal handling
    by utilizing the built-in `max` function.
  * Removed redundant `return` statements from multiple files to
    satisfy `gopls` checks.

# v0.1.32 (2025-10-21 02:30:19)

* Dependency Updates
  * Updated
    [`klauspost/compress`](https://github.com/klauspost/compress)
    from `v1.18.0` to `v1.18.1`.

# v0.1.31 (2025-10-19 05:16:32)

* New Features & Improvements
  * Optimized string formatting operations by utilizing `fmt.Appendf`
    in place of `fmt.Sprintf` wrapped in byte slices.
  * Modernized conditional logic and data types by utilizing the
    built-in `max` function and the `any` type.
  * Updated the TELNET negotiation logic to identify and skip
    malformed sub-negotiation packets.

# v0.1.30 (2025-10-14 01:46:21)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.2` to `v1.25.3`.

# v0.1.29 (2025-10-09 17:09:25)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.42.0` to `v0.43.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.35.0` to `v0.36.0`.
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.28.0` to `v0.29.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.45.0` to `v0.46.0`.
  * Updated [`x/tools`](https://golang.org/x/tools)
    from `v0.37.0` to `v0.38.0`.

# v0.1.28 (2025-10-08 14:00:22)

* Dependency Updates
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.36.0` to `v0.37.0`.

# v0.1.27 (2025-10-07 23:47:27)

* Build System Improvements
  * Removed the unnecessary `SHELL` override from the `Makefile`.
* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.1` to `v1.25.2`.
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.7.1` to `v0.7.2`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.44.0` to `v0.45.0`.

# v0.1.26 (2025-09-17 15:25:43)

* Documentation Updates
  * Regenerated project documentation only.

# v0.1.25 (2025-09-17 15:20:51)

* Internal Improvements
  * Enabled (and appeased) the `godoclint` linter.

# v0.1.24 (2025-09-17 15:05:39)

* Build System Improvements
  * Added a new (MIT-0 licensed) lint setup script to automate
    the installation of Go-based linters and development tools.
  * Added a new script to facilitate automated dependency updates.
  * Added these scripts to be checked by the `shfmt` and
    ShellCheck linters.

# v0.1.23 (2025-09-13 23:43:22)

* Dependency Updates
  * Updated [`x/mod`](https://golang.org/x/mod)
    from `v0.27.0` to `v0.28.0`.
  * Updated [`x/net`](https://golang.org/x/net)
    from `v0.43.0` to `v0.44.0`.
  * Updated [`x/tools`](https://golang.org/x/tools) 
    from `v0.36.0` to `v0.37.0`.

# v0.1.22 (2025-09-10 15:08:34)

* Dependency Updates
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.41.0` to `v0.42.0`.

# v0.1.21 (2025-09-08 05:21:02)

* Build System Improvements
  * Updated the `Makefile` to check for the `systemctl` command
    before trying to execute it during the installation process.
  * Tidied the `go.sum` file.

# v0.1.20 (2025-09-08 05:12:30)

* Dependency Updates
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.34.0` to `v0.35.0`.

# v0.1.19 (2025-09-08 01:58:49)

* New Features & Improvements
  * Mitigated potential crashes in the connection termination logic.
  * Implemented additional safety checks and improved locking
    during connection termination.
  * Ensured terminated connections were removed from the active
    sessions map.
* Build System Improvements
  * Improved `setcap` detection in the `Makefile`.
* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.25.0` to `v1.25.1`.
  * Updated [`x/sync`](https://golang.org/x/sync)
    from `v0.16.0` to `v0.17.0`.
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.35.0` to `v0.36.0`.

# v0.1.18 (2025-09-06 04:43:46)

* New Features & Improvements
  * Added support for lzip compression of log files.
* Build System Improvements
  * Updated the cross-compilation script to use POSIX-conforming
    shell syntax for PID referencing.
* Dependency Updates
  * Added
    [`sorairolake/lzip-go`](https://github.com/sorairolake/lzip-go)
    `v0.3.8`.
  * Removed [`google/go-cmp`](https://github.com/google/go-cmp)
    `v0.7.0`.

# v0.1.17 (2025-09-04 00:48:36)

* Build System Improvements
  * Refactored `Makefile` to use the colon shell builtin instead of
    the `true` command.
  * Integrated automatic `README.md` restoration into the `Makefile`
    linting target.
* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.9` to `v1.0.10`.

# v0.1.16 (2025-09-01 10:09:54)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.8` to `v1.0.9`.

# v0.1.15 (2025-08-31 21:42:25)

* Dependency Updates
  * Updated [`spf13/pflag`](https://github.com/spf13/pflag)
    from `v1.0.7` to `v1.0.8`.

# v0.1.14 (2025-08-31 05:27:40)

* New Features & Improvements
  * Removed "`b`", "`3`", and "`4`" from the safe character subset
    used for shareable username generation.
* Dependency Updates
  * Updated [`ulikunitz/xz`](https://github.com/ulikunitz/xz)
    from `v0.5.13` to `v0.5.15`.

# v0.1.13 (2025-08-22 07:00:40)

* New Features & Improvements
  * Corrected misplaced parentheses in the mDNS help text.
* Dependency Updates
  * Updated [`ulikunitz/xz`](https://github.com/ulikunitz/xz)
    from `v0.5.12` to `v0.5.13`.

# v0.1.12 (2025-08-19 18:41:46)

* New Features & Improvements
  * Integrated `gops` and mDNS status into the interactive
    configuration display.
  * Updated the mDNS descriptions to use more precise wording.
* Build System Improvements
  * Modified the `Makefile` to skip granting capabilities
    when installing inside a Docker container.
* Dependency Updates
  * Updated [`etcd/bbolt`](https://go.etcd.io/bbolt)
    from `v1.4.2` to `v1.4.3`.

# v0.1.11 (2025-08-15 11:54:36)

* CI/CD Updates
  * Switched back to using the binary `golangci-lint` installer.

# v0.1.10 (2025-08-13 21:34:44)

* New Features & Improvements
  * Further restricted the safe character subset used for
    generating shareable usernames.
* Build System Improvements
  * Improved the `Makefile` and cross-compilation scripts to better
    handle custom Go toolchains and checksum database settings.
  * Refined the `go` command detection logic in the build system.

# v0.1.9 (2025-08-12 22:24:05)

* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.24.6` to `v1.25.0`.
* CI/CD Updates
  * Switched the `golangci-lint` installation method to build from
    source code via `go install` to accommodate the Go major
    version update.

# v0.1.8 (2025-08-12 01:43:39)

* New Features & Improvements
  * Implemented mDNS-SD (Multicast DNS Service Discovery) support
    for SSH listeners.
  * Added a new `--mdns` command-line flag to enable mDNS service
    advertisements.
  * Reordered the startup sequence to ensure the version
    information is always printed early during initialization.
  * Removed broken support for Microsoft Go `systemcrypto`
    FIPS 140 backend.
* Dependency Updates
  * Added [`hashicorp/mdns`](https://github.com/hashicorp/mdns)
    `v1.0.6`.
  * Added [`google/go-cmp`](https://github.com/google/go-cmp)
    `v0.7.0`.
  * Added [`miekg/dns`](https://github.com/miekg/dns)
    `v1.1.68`.
  * Added [`x/mod`](https://golang.org/x/mod)
    `v0.27.0`.
  * Added [`x/net`](https://golang.org/x/net)
    `v0.43.0`.
  * Added [`x/sync`](https://golang.org/x/sync)
    `v0.16.0`.
  * Added [`x/tools`](https://golang.org/x/tools)
    `v0.36.0`.

# v0.1.7 (2025-08-08 00:05:24)

* Dependency Updates
  * Updated [`arl/statsviz`](https://github.com/arl/statsviz)
    from `v0.7.0` to `v0.7.1`.
  * Updated [`x/crypto`](https://golang.org/x/crypto)
    from `v0.40.0` to `v0.41.0`.
  * Updated [`x/term`](https://golang.org/x/term)
    from `v0.33.0` to `v0.34.0`.

# v0.1.6 (2025-08-07 13:07:02)

* Dependency Updates
  * Updated [`x/sys`](https://golang.org/x/sys)
    from `v0.34.0` to `v0.35.0`.

# v0.1.5 (2025-08-07 00:34:16)

* New Features & Improvements
  * Added the `--license` command-line option to display the
    software license details.
  * Added support for ECDSA host keys
    (and the `ssh_host_ecdsa_key.pem` file).
  * Enhanced `gops` diagnostic agent management to ensure clean
    shutdowns across all exit paths.
  * Removed the characters "`g`" and "`9`" from the shareable
    username generation safe character subset.
  * Optimized the `stripEmoji` function by preallocating the
    output buffer.
  * Improved the `Connection` struct layout to reduce
    memory usage by eliminating padding.
* Build System Improvements
  * Modified the `Makefile` to use the `GO` variable for the full
    Go compiler path.
  * Updated the `distclean` `make` target to include the
    `ssh_host_ecdsa_key.pem` file.
  * Improved the `Makefile` to automatically enable `GOSUMDB`
    if it is detected as being disabled.
* CI/CD Updates
  * Configured the GitLab CI/CD pipeline to save and restore
    [vendored](https://go.dev/ref/mod#vendoring) dependencies.
  * Optimized the GitLab CI/CD build environment by removing
    the redundant installation of GNU Make.
  * Consolidated multiple Python `pip` installation commands
    into a single step for improved pipeline efficiency.
  * Explicitly set `GOSUMDB` and `GOPROXY` environment variables
    in the GitLab CI/CD configuration.
  * Disabled Go toolchain telemetry in the GitLab CI/CD
    build environment.
* Dependency Updates
  * Updated the
    [Go compiler and libraries](https://go.dev/doc/devel/release)
    from `v1.24.5` to `v1.24.6`.

# v0.1.4 (2025-08-01 23:57:49)

* New Features & Improvements
  * Fixed a bug where the database log level was being checked
    before the database was enabled.

# v0.1.3 (2025-08-01 22:07:08)

* New Features & Improvements
  * Implemented logging for the BBoltDB database engine.
  * Added the `--db-loglevel` command-line flag to configure
    the database engine logging output level.
  * Renamed the `--no-gops` flag to `--gops` and avoid starting
    the `gops` diagnostic agent by default.
  * Fixed back-end connections for IPv6 systems by properly
    utilizing `net.JoinHostPort`.
  * Removed support for shorthand command-line flags.
* Build System Improvements
  * Added a `golist` `make` target to identify
    outdated dependencies.
  * Extended the cross-compilation script to add support for
    `linux/mipssf` targets (no-FPU hardware requiring
    software floating point).
* Testing Improvements
  * Integrated `govulncheck` into the Makefile and linting target
    to identify potential vulnerabilities.
* CI/CD Updates
  * Optimized the GitLab CI/CD pipeline by removing redundant
    diagnostic output and tool installation steps.
  * Integrated `govulncheck` into the automated
    GitLab CI/CD pipeline.

# v0.1.2 (2025-07-30 23:28:13)

* New Features & Improvements
  * Added the `--cert-dir` configuration option to specify the
    SSH host certificate directory.
  * Added the `--cert-perm` configuration option to define the
    octal permissions for generated host keys.
  * Enhanced the interactive configuration display to include
    the active certificate directory.
  * Updated the code to utilize `filepath.Join` for consistent
    path construction across platforms.
  * Standardized the default format for file permissions across
    all configuration options.
* CI/CD Updates
  * Improved the GitLab CI/CD pipeline by adding the `GIT_DEPTH`
    variable (defined to `0`) to the configuration, ensuring a
    full repository clone, as required for automatic versioning.
  * Fixed a bug affecting the documentation generation process
    within the GitLab CI/CD pipeline by using the correct
    command-line flags.

# v0.1.1 (2025-07-29 04:19:57)

* Initial public release.

<!--
NOTE: Date and time for git tags generated with:
git for-each-ref --sort=creatordate \
  --format='%(refname:short) %(creatordate:unix)' refs/tags |
while read -r tag ts; do
  utc=$(date -u -d "@$ts" +"("%Y-%m-%d" "%H:%M:%S")")
  printf '%s %s\n' "${tag:?}" "${utc:?}"
done
-->
<!--
Local Variables:
mode: markdown
indent-tabs-mode: nil
fill-column: 72
eval: (setq-local display-fill-column-indicator-column 72)
eval: (display-fill-column-indicator-mode 1)
End:
-->
<!-- vim: set ft=markdown expandtab cc=72 conceallevel=0 : -->
<!-- EOF -->
