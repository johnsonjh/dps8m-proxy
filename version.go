///////////////////////////////////////////////////////////////////////////////////////////////////
// DPS8M Proxy - version.go
// Copyright (c) 2025-2026 Jeffrey H. Johnson
// Copyright (c) 2025-2026 The DPS8M Development Team
// SPDX-License-Identifier: MIT
// scspell-id: 4dc282c4-6bd2-11f0-a475-80ee73e9b8e7
///////////////////////////////////////////////////////////////////////////////////////////////////

// DPS8M Proxy
//
//nolint:godoclint,nolintlint
package main

///////////////////////////////////////////////////////////////////////////////////////////////////

import (
	_ "embed"
	"fmt"
	"log"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"
)

///////////////////////////////////////////////////////////////////////////////////////////////////

//go:embed .version
var versionText string

///////////////////////////////////////////////////////////////////////////////////////////////////

var readBuildInfo = debug.ReadBuildInfo

///////////////////////////////////////////////////////////////////////////////////////////////////

var nameReplacements = []struct {
	old, new string
}{
	{"pub/linux/libs/security", "..."},
	{"github.com/", ""},
	{"gitlab.com/", ""},
}

///////////////////////////////////////////////////////////////////////////////////////////////////

var versionReplacements = []struct {
	old, new string
}{
	// {"v1.5.4-0.20250319132907-e064f32e3674", "v1.5.4* (2025-Mar-19, ge064f32)"},
}

///////////////////////////////////////////////////////////////////////////////////////////////////

var gitSHARegexp = regexp.MustCompile("^[0-9a-f]{40}$")

///////////////////////////////////////////////////////////////////////////////////////////////////

var pseudoVersionRegexp = regexp.MustCompile(
	`^(v\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*?)?)` +
		`(?:-0\.|\.0\.|-)(\d{14})-([0-9a-f]{12})(?:\+incompatible)?(?:\+dirty)?$`,
)

///////////////////////////////////////////////////////////////////////////////////////////////////

func isGitSHA(s string) bool {
	return gitSHARegexp.MatchString(s)
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func printVersion(short bool) {
	versionString := "DPS8M Proxy"

	v := getMainModuleVersion()
	if v != "" {
		versionString += " " + v
	}

	if !strings.Contains(versionString, " (") {
		info, ok := readBuildInfo()
		if ok {
			var date, commit string

			var modified bool

			const (
				vcsTime     = "vcs.time"
				vcsRevision = "vcs.revision"
				vcsModified = "vcs.modified"
			)

			for _, setting := range info.Settings {
				switch setting.Key {
				case vcsTime:
					date = setting.Value

				case vcsRevision:
					commit = setting.Value

				case vcsModified:
					modified = (setting.Value == "true")
				}
			}

			t, err := time.Parse(time.RFC3339, date)
			if err != nil {
				t = time.Now()
			}

			tdate := t.Format("2006-Jan-02")

			if commit != "" && isGitSHA(commit) {
				commit = commit[:7]
			}

			if date != "" && commit != "" {
				if modified {
					versionString += fmt.Sprintf(" (%s g%s+)",
						tdate, commit)
				} else {
					versionString += fmt.Sprintf(" (%s g%s)",
						tdate, commit)
				}
			}
		}
	}

	versionString += fmt.Sprintf(" [%s/%s]",
		runtime.GOOS, runtime.GOARCH)

	if showVersion {
		fmt.Printf("%s\r\n",
			versionString)

		if !short {
			fmt.Printf("\r\n")
			printVersionTable()
			fmt.Printf("\r\n")
		}
	} else {
		log.Printf("%s\r\n",
			versionString)
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func printVersionTable() {
	type row struct {
		Name,
		Version string
	}

	var rows []row

	info, ok := readBuildInfo()
	if ok {
		v := getMainModuleVersion()

		if strings.TrimSpace(versionText) != "" {
			i := strings.Index(v, " (")
			if i != -1 {
				v = v[:i]
			}
		}

		rows = append(
			rows,
			row{
				Name:    sanitizeName(info.Main.Path),
				Version: v,
			},
		)

		for _, dep := range info.Deps {
			for dep.Replace != nil {
				dep = dep.Replace
			}

			orig := dep.Version
			v := sanitizeVersion(orig)

			if v == orig {
				formatted := formatPseudoVersion(orig)
				if formatted != orig {
					v = formatted
				} else {
					v = trimVersion(orig, dep.Sum)
					if strings.Contains(orig, "+dirty") {
						v += "*"
					}
				}
			}

			rows = append(
				rows,
				row{
					Name:    sanitizeName(dep.Path),
					Version: v,
				},
			)
		}
	}

	raw := runtime.Version()
	hasDirty := strings.Contains(raw, "+dirty")

	compVer := raw

	idx := strings.IndexFunc(
		raw,
		func(r rune) bool {
			return r >= '0' && r <= '9'
		},
	)
	if idx >= 0 {
		compVer = "v" + raw[idx:]
	}

	compVer = formatCompilerVersion(compVer)

	if runtime.Compiler == "gc" {
		i := strings.Index(compVer, " ")
		if i != -1 {
			compVer = compVer[:i]
		}
	}

	if hasDirty {
		compVer += "*"
	}

	rows = append(
		rows,
		row{
			Name: fmt.Sprintf("Go compiler (%s)",
				runtime.Compiler),
			Version: compVer,
		},
	)

	var componentName string

	componentRuneWidthAdj := 0

	if haveUTF8console {
		componentName = "📦 Component"
		componentRuneWidthAdj = 1
	} else {
		componentName = "Component"
	}

	componentVersion := "Version"

	maxName, maxVer := 0, 0

	for _, r := range rows {
		nameLen := utf8.RuneCountInString(r.Name)
		verLen := utf8.RuneCountInString(r.Version)

		if nameLen > maxName {
			maxName = nameLen
		}

		if verLen > maxVer {
			maxVer = verLen
		}
	}

	nameLen := utf8.RuneCountInString(componentName)
	if nameLen > maxName {
		maxName = nameLen
	}

	verLen := utf8.RuneCountInString(componentVersion)
	if verLen > maxVer {
		maxVer = verLen
	}

	border := fmt.Sprintf(
		"+=%s=+=%s=+\r\n",
		strings.Repeat("=", maxName), strings.Repeat("=", maxVer),
	)

	fmt.Print(border)

	fmt.Printf("| %-*s | %-*s |\r\n",
		maxName-componentRuneWidthAdj, componentName, maxVer, componentVersion)

	fmt.Print(border)

	for _, r := range rows {
		fmt.Printf("| %-*s | %-*s |\r\n",
			maxName, r.Name, maxVer, r.Version)
	}

	fmt.Print(border)
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func sanitizeName(name string) string {
	for _, rep := range nameReplacements {
		name = strings.ReplaceAll(name, rep.old, rep.new)
	}

	return name
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func sanitizeVersion(version string) string {
	for _, rep := range versionReplacements {
		version = strings.ReplaceAll(version, rep.old, rep.new)
	}

	return version
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func formatPseudoVersion(version string) string {
	matches := pseudoVersionRegexp.FindStringSubmatch(version)
	if len(matches) != 4 {
		return version
	}

	t, err := time.Parse("20060102150405", matches[2])
	if err != nil {
		return version
	}

	return fmt.Sprintf("%s* (%s, g%s)",
		matches[1], t.Format("2006-Jan-02"), matches[3][:7])
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func trimVersion(version, sum string) string {
	if sum == "" {
		before, _, found := strings.Cut(version, "-")
		if found {
			return before
		}
	}

	return version
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func formatCompilerVersion(ver string) string {
	ver = strings.ReplaceAll(ver, " gccgo ", " ")
	ver = strings.ReplaceAll(ver, " (GCC) ", ", GCC v")
	count := 0

	for i, r := range ver {
		if r == ' ' {
			count++

			if count == 3 {
				return ver[:i]
			}
		}
	}

	return ver
}

///////////////////////////////////////////////////////////////////////////////////////////////////

func getMainModuleVersion() string {
	v := strings.TrimSpace(versionText)
	if v == "" {
		info, ok := readBuildInfo()
		if ok {
			v = info.Main.Version
		}
	}

	if v == "" {
		return ""
	}

	sv := sanitizeVersion(v)
	if sv != v {
		return sv
	}

	if strings.Contains(v, " (") {
		return sanitizeVersion(v)
	}

	if v == "(devel)" { //nolint:goconst,nolintlint
		return v
	}

	clean := v

	i := strings.IndexAny(v, " +*")
	if i != -1 {
		clean = v[:i]
	}

	isDev := strings.Contains(clean, "-")

	base := clean

	before, _, ok := strings.Cut(clean, "-")
	if ok {
		base = before
	}

	res := base
	if strings.Contains(v, "+dirty") || strings.Contains(v, "*") {
		res += "*"
	}

	if isDev {
		res += "-dev"
	}

	return sanitizeVersion(res)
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
