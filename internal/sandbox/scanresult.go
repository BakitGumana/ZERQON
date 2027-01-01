package sandbox

// What a scanner's silence means. A quiet scanner prints the same nothing when
// the target has nothing and when no request ever reached it, and a model
// reads both as "clean". The runner says which one it was, where it can tell.

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// quietScanners print only hits, so an empty output needs explaining.
var quietScanners = map[string]bool{"nuclei": true, "httpx": true, "katana": true, "ffuf": true}

// shells may start a server of their own inside the container, so a loopback
// address in their script can be meant.
var shells = map[string]bool{"sh": true, "bash": true, "ash": true, "dash": true, "zsh": true, "python": true, "python3": true, "node": true}

var (
	loopbackURL  = regexp.MustCompile(`(?i)\bhttps?://(localhost|127(\.\d+){3}|\[::1\])([:/?#\s"']|$)`)
	ffufProgress = regexp.MustCompile(`Progress: \[(\d+)/(\d+)\].*?Errors: (\d+)`)
	terminalCode = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
)

func program(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(argv[0], `\`, "/"))), ".exe")
}

// loopbackTarget returns the argument that points a tool at this machine.
// Inside the container that address is the container, never the target.
func loopbackTarget(argv []string) string {
	if shells[program(argv)] {
		return ""
	}
	for i := 1; i < len(argv); i++ {
		if strings.Contains(strings.ToLower(argv[i-1]), "proxy") && strings.HasPrefix(argv[i-1], "-") {
			continue // the value of a proxy flag is not a target
		}
		arg := strings.TrimSpace(argv[i])
		if isLoopbackHost(arg) || (!strings.HasPrefix(arg, "-") && loopbackURL.MatchString(arg)) {
			return arg
		}
	}
	return ""
}

func isLoopbackHost(s string) bool {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Hostname()
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	if strings.EqualFold(s, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(s, "[]"))
	return ip != nil && ip.IsLoopback()
}

// audibleArgv drops ffuf's silent flag: with it, a scan whose every request
// failed prints nothing and exits 0.
func audibleArgv(argv []string) []string {
	if program(argv) != "ffuf" {
		return argv
	}
	out := make([]string, 0, len(argv))
	for _, a := range argv {
		if a != "-s" {
			out = append(out, a)
		}
	}
	return out
}

// describeScan turns a tool's raw streams into what the model reads, and
// reports the exit code the result deserves.
func describeScan(argv []string, stdout, stderr []byte, exit int) ([]byte, int) {
	raw := append(append([]byte{}, stdout...), stderr...)
	if shells[program(argv)] {
		if loopbackURL.MatchString(strings.Join(argv, " ")) {
			raw = append(raw, "\n[note: this command ran inside a container, where localhost is the container itself. If the target runs on the operator's machine, this command did not reach it - use the http tool]"...)
		}
		return raw, exit
	}
	if program(argv) == "ffuf" {
		return describeFfuf(raw, stdout, stderr, exit)
	}
	if exit == 0 && quietScanners[program(argv)] && strings.TrimSpace(string(raw)) == "" {
		return []byte("[no output. This tool prints nothing both when it finds nothing and when the target never answered. Confirm with the http tool that the target answers before you record a negative]"), exit
	}
	return raw, exit
}

func describeFfuf(raw, stdout, stderr []byte, exit int) ([]byte, int) {
	all := ffufProgress.FindAllSubmatch(stderr, -1)
	if exit != 0 || len(all) == 0 {
		return raw, exit // a usage error explains itself
	}
	last := all[len(all)-1]
	sent, _ := strconv.Atoi(string(last[1]))
	total, _ := strconv.Atoi(string(last[2]))
	failed, _ := strconv.Atoi(string(last[3]))
	hits := strings.TrimSpace(strings.ReplaceAll(terminalCode.ReplaceAllString(string(stdout), ""), "\r", ""))
	// First, so that a clipped output keeps it.
	var head string
	switch {
	case failed > 0 && failed >= sent && hits == "":
		head = fmt.Sprintf("[SCAN FAILED: all %d requests got no response. Nothing was tested, so this says nothing about the target: do not record a negative or a tested cell]", sent)
		exit = 1
	case failed > 0 || sent < total:
		head = fmt.Sprintf("[scan incomplete: %d of %d paths sent, %d of them got no response. Those paths are untested]", sent, total, failed)
	case hits == "":
		head = fmt.Sprintf("[%d paths answered, none matched the status filter]", sent)
	default:
		head = fmt.Sprintf("[%d paths answered]", sent)
	}
	return []byte(strings.TrimSpace(head + "\n" + hits)), exit
}
