package evidence

import (
	"bufio"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	OutcomeReproduced = "reproduced" // still open, same service
	OutcomeChanged    = "changed"    // still open, different banner
	OutcomeFixed      = "fixed"      // no longer reachable, on a machine that answers
	OutcomeNoAnswer   = "no_answer"  // the whole machine is silent: nothing is proven
)

// ErrNoAnswer is what a Probe returns when nothing came back at all, neither
// a connection nor a refusal: the port is filtered, or the machine is off or
// out of reach. One probe cannot tell which.
var ErrNoAnswer = errors.New("no answer")

// signsOfLife are the ports tried on a machine none of whose recorded ports
// answered: a refusal is enough to know that it is there.
var signsOfLife = []int{443, 80, 22}

type Outcome struct {
	Finding Finding `json:"finding"`
	Result  string  `json:"result"`
	Detail  string  `json:"detail"`
}

// Probe reports whether ip:port accepts a TCP connection and, if so, the
// banner it volunteers within a short read window (empty if none). A refused
// connection is (false, "", nil), silence is ErrNoAnswer.
type Probe func(ip string, port int) (open bool, banner string, err error)

// TCPProbe is the production probe: a plain TCP connect plus a brief read.
func TCPProbe(timeout time.Duration) Probe {
	return func(ip string, port int) (bool, string, error) {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
		if err != nil {
			if msg := err.Error(); strings.Contains(msg, "refused") || strings.Contains(msg, "reset") { // the machine did answer
				return false, "", nil
			}
			return false, "", ErrNoAnswer
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		line, _ := bufio.NewReader(conn).ReadString('\n')
		return true, line, nil
	}
}

// Replay re-probes each finding. A banner is compared only when one was
// recorded and the service volunteers one again (an HTTP server, for
// instance, sends nothing until asked, so it can't be compared this way).
//
// A port that stays silent counts as fixed only if the machine shows a sign
// of life elsewhere: a server that is off, or a scan from the wrong network,
// must not close a remediation ticket.
func Replay(findings []Finding, probe Probe) []Outcome {
	outcomes := make([]Outcome, 0, len(findings))
	alive := map[string]bool{}
	for _, f := range findings {
		open, banner, err := probe(f.IP, f.Port)
		if err == nil {
			alive[f.IP] = true
		}
		o := Outcome{Finding: f}
		switch {
		case errors.Is(err, ErrNoAnswer):
			o.Result = OutcomeNoAnswer
		case err != nil:
			o.Result, o.Detail = OutcomeReproduced, "probe error, treated as not fixed: "+err.Error()
		case !open:
			o.Result, o.Detail = OutcomeFixed, "port no longer accepts connections"
		case f.BannerSHA256 != "" && banner != "" && !bannerMatches(f, banner):
			o.Result, o.Detail = OutcomeChanged, "port still open, but the service answers differently"
		default:
			o.Result, o.Detail = OutcomeReproduced, "port still accepts connections"
		}
		outcomes = append(outcomes, o)
	}
	for i := range outcomes {
		o := &outcomes[i]
		if o.Result != OutcomeNoAnswer {
			continue
		}
		ip := o.Finding.IP
		if _, known := alive[ip]; !known {
			alive[ip] = answersSomewhere(ip, probe)
		}
		if alive[ip] {
			o.Result, o.Detail = OutcomeFixed, "port no longer answers, while the machine does (filtered)"
		} else {
			o.Detail = "the machine does not answer at all: off, out of reach from here, or entirely filtered"
		}
	}
	return outcomes
}

func answersSomewhere(ip string, probe Probe) bool {
	for _, port := range signsOfLife {
		if _, _, err := probe(ip, port); err == nil {
			return true
		}
	}
	return false
}

// bannerMatches compares the first line the service sent now with the one
// recorded (service detection keeps the first line, sometimes trimmed).
func bannerMatches(f Finding, banner string) bool {
	if BannerHash(banner) == f.BannerSHA256 {
		return true
	}
	trimmed := trimLine(banner)
	return trimmed != "" && (BannerHash(trimmed) == f.BannerSHA256 || trimmed == trimLine(f.Banner))
}

func trimLine(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}
