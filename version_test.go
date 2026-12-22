///////////////////////////////////////////////////////////////////////////////////////////////////
// DPS8M Proxy - version_test.go
// Copyright (c) 2025-2026 Jeffrey H. Johnson
// Copyright (c) 2025-2026 The DPS8M Development Team
// SPDX-License-Identifier: MIT
// scspell-id: a2f33500-3b42-11f1-b5ba-80ee73e9b8e7
///////////////////////////////////////////////////////////////////////////////////////////////////

// DPS8M Proxy
//
//nolint:godoclint,nolintlint
package main

///////////////////////////////////////////////////////////////////////////////////////////////////

import (
	"bytes"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	"go.uber.org/goleak"
)

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestGetMainModuleVersion(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	if enableGops {
		gopsClose()
	}

	defer goleak.VerifyNone(t)

	originalVersionText := versionText
	originalReadBuildInfo := readBuildInfo

	defer func() {
		versionText = originalVersionText
		readBuildInfo = originalReadBuildInfo
	}()

	t.Run( //nolint:paralleltest,nolintlint
		"Priority of versionText",
		func(t *testing.T) {
			versionText = "v9.9.9\n"
			got := getMainModuleVersion()

			want := "v9.9.9"
			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)

	t.Run( //nolint:paralleltest,nolintlint
		"Dev version",
		func(t *testing.T) {
			versionText = "v1.1.8-0.20260424221546-c497c3506794"
			got := getMainModuleVersion()

			want := "v1.1.8-dev"
			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)

	t.Run( //nolint:paralleltest,nolintlint
		"Dirty dev version",
		func(t *testing.T) {
			versionText = "v1.1.8-0.20260424221546-c497c3506794+dirty"
			got := getMainModuleVersion()

			want := "v1.1.8*-dev"
			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)

	const prettyVersion = "v1.1.9 (2026-Apr-27 g443ff0e)"

	t.Run( //nolint:paralleltest,nolintlint
		"Pretty version",
		func(t *testing.T) {
			versionText = prettyVersion
			got := getMainModuleVersion()

			want := prettyVersion
			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)

	const v119 = "v1.1.9"

	t.Run( //nolint:paralleltest,nolintlint
		"Fallback to BuildInfo (No VCS)",
		func(t *testing.T) {
			versionText = ""
			readBuildInfo = func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{
					Main: debug.Module{
						Version: v119,
					},
				}, true
			}

			got := getMainModuleVersion()
			want := v119

			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)

	t.Run( //nolint:paralleltest,nolintlint
		"Fallback to BuildInfo (With VCS)",
		func(t *testing.T) {
			versionText = ""
			readBuildInfo = func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{
					Main: debug.Module{
						Version: v119,
					},
					Settings: []debug.BuildSetting{
						{
							Key:   "vcs.revision",
							Value: "1234567890abcdef1234567890abcdef12345678",
						},
						{
							Key:   "vcs.time",
							Value: "2026-04-27T12:00:00Z",
						},
					},
				}, true
			}

			got := getMainModuleVersion()

			want := v119

			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)

	const devel = "(devel)"

	t.Run( //nolint:paralleltest,nolintlint
		"BuildInfo (Devel)",
		func(t *testing.T) {
			versionText = ""
			readBuildInfo = func() (*debug.BuildInfo, bool) {
				return &debug.BuildInfo{
					Main: debug.Module{
						Version: devel,
					},
				}, true
			}

			got := getMainModuleVersion()
			want := devel

			if got != want {
				t.Errorf("getMainModuleVersion() = %q, want %q",
					got, want)
			}
		},
	)
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestPrintVersion_Mocked(_ *testing.T) { //nolint:paralleltest,nolintlint
	originalVersionText := versionText
	originalReadBuildInfo := readBuildInfo
	originalShowVersion := showVersion

	defer func() {
		versionText = originalVersionText
		readBuildInfo = originalReadBuildInfo
		showVersion = originalShowVersion
	}()

	showVersion = false

	const prettyVersion = "v1.1.9 (2026-Apr-27 g443ff0e)"

	versionText = prettyVersion
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main: debug.Module{
				Version: "v1.1.9",
			},
			Settings: []debug.BuildSetting{
				{
					Key:   "vcs.revision",
					Value: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
				},
				{
					Key:   "vcs.time",
					Value: "2026-01-01T00:00:00Z",
				},
			},
		}, true
	}

	printVersion(true)
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestPrintVersionTable_ReplacedDeps(t *testing.T) { //nolint:paralleltest,nolintlint
	if enableGops {
		gopsClose()
	}

	defer goleak.VerifyNone(t)

	originalVersionText := versionText
	originalReadBuildInfo := readBuildInfo
	originalStdout := os.Stdout

	defer func() {
		versionText = originalVersionText
		readBuildInfo = originalReadBuildInfo
		os.Stdout = originalStdout
	}()

	const testVersion = "v1.2.0"

	versionText = testVersion
	readBuildInfo = func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main: debug.Module{
				Path:    "gitlab.com/dps8m/proxy",
				Version: testVersion,
			},
			Deps: []*debug.Module{
				{
					Path:    "github.com/arl/statsviz",
					Version: "v0.8.2",
					Replace: &debug.Module{
						Path:    "github.com/johnsonjh/statsviz",
						Version: "v0.8.3-0.20261216182535-1c829b16ce18",
					},
				},
				{
					Path:    "github.com/google/gops",
					Version: "v0.3.29",
					Sum:     "h1:example",
				},
			},
		}, true
	}

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() failed: %v", err)
	}

	os.Stdout = writer

	printVersionTable()

	_ = writer.Close()

	var buf bytes.Buffer

	_, copyErr := io.Copy(&buf, reader)
	if copyErr != nil {
		t.Fatalf("io.Copy() failed: %v", copyErr)
	}

	_ = reader.Close()

	out := buf.String()

	if !strings.Contains(out, "johnsonjh/statsviz") {
		t.Errorf("expected replaced module name in output, got:\n%s", out)
	}

	if strings.Contains(out, "arl/statsviz") {
		t.Errorf("unexpected original module name in output, got:\n%s", out)
	}

	if !strings.Contains(out, "v0.8.3* (2026-Dec-16, g1c829b1)") {
		t.Errorf("expected formatted replaced version in output, got:\n%s", out)
	}

	if !strings.Contains(out, "google/gops") || !strings.Contains(out, "v0.3.29") {
		t.Errorf("expected normal dependency in output, got:\n%s", out)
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
