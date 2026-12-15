package node

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

// denyFile is deny.txt in the data directory: one peer id or IP address per
// line, '#' starts a comment. It is read again when it changes, so the owner
// can refuse a peer without restarting the node and dropping running jobs.
// An IP or CIDR range (159.146.0.0/16) matches direct connections only: a
// relayed peer shows the relay's address, and refusing that would refuse
// everyone behind the relay. A relay (a seed) refuses the address itself,
// though, so a denied host cannot take a relay slot from it either (gater.go).
//
// After the id or address a line may carry two fields:
//
//	12D3KooW... until=2026-12-16T18:00:00Z reason=probed a production site # note
//
// until= (RFC 3339) ends the entry by itself: a suspension instead of a ban.
// reason= runs to the comment and is sent to the refused node with the
// refusal, so it learns why and for how long; the comment stays private.
type denyFile struct {
	mu      sync.Mutex
	checked time.Time
	mod     time.Time
	size    int64
	entries map[string]denyEntry
	nets    []denyNet
}

// denyEntry is one line of deny.txt. A zero until never ends.
type denyEntry struct {
	until  time.Time
	reason string
}

type denyNet struct {
	net *net.IPNet
	denyEntry
}

func (e denyEntry) active(now time.Time) bool { return e.until.IsZero() || now.Before(e.until) }

// parseDenyLine reads one line without its comment: the id, address or
// range, then the optional until= and reason= fields.
func parseDenyLine(line string) (key string, e denyEntry) {
	if i := strings.Index(line, "reason="); i >= 0 {
		e.reason = strings.TrimSpace(line[i+len("reason="):])
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", e
	}
	for _, f := range fields[1:] {
		if v, ok := strings.CutPrefix(f, "until="); ok {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				e.until = t
			}
		}
	}
	return fields[0], e
}

// refresh rereads deny.txt when it changed, at most every two seconds. The
// caller holds d.mu.
func (n *Node) refreshDenyLocked(d *denyFile) {
	now := time.Now()
	if now.Sub(d.checked) <= 2*time.Second {
		return
	}
	d.checked = now
	path := filepath.Join(n.cfg.DataDir, "deny.txt")
	st, err := os.Stat(path)
	if err != nil {
		d.entries, d.nets, d.mod, d.size = nil, nil, time.Time{}, 0
		return
	}
	if st.ModTime().Equal(d.mod) && st.Size() == d.size {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	d.entries, d.nets = map[string]denyEntry{}, nil
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, e := parseDenyLine(line)
		if key == "" {
			continue
		}
		if strings.Contains(key, "/") {
			if _, ipnet, err := net.ParseCIDR(key); err == nil {
				d.nets = append(d.nets, denyNet{ipnet, e})
			}
			continue
		}
		// The last line for a key wins, so appending a new line replaces an
		// older one, as a ban after a suspension must.
		d.entries[key] = e
	}
	d.mod, d.size = st.ModTime(), st.Size()
}

// deniedIP reports whether deny.txt lists ip, alone or inside a range.
func (n *Node) deniedIP(ip net.IP) bool {
	_, ok := n.ipDenial(ip)
	return ok
}

func (n *Node) ipDenial(ip net.IP) (denyEntry, bool) {
	if ip == nil || n.cfg.DataDir == "" {
		return denyEntry{}, false
	}
	d := &n.denyFile
	d.mu.Lock()
	defer d.mu.Unlock()
	n.refreshDenyLocked(d)
	now := time.Now()
	if e, ok := d.entries[ip.String()]; ok && e.active(now) {
		return e, true
	}
	for _, r := range d.nets {
		if r.net.Contains(ip) && r.active(now) {
			return r.denyEntry, true
		}
	}
	return denyEntry{}, false
}

func (n *Node) fileDenied(remote peer.ID, addr string) bool {
	_, ok := n.fileDenial(remote, addr)
	return ok
}

// fileDenial is the deny.txt entry that refuses remote, by id or, for a direct
// connection, by address.
func (n *Node) fileDenial(remote peer.ID, addr string) (denyEntry, bool) {
	if n.cfg.DataDir == "" {
		return denyEntry{}, false
	}
	d := &n.denyFile
	d.mu.Lock()
	n.refreshDenyLocked(d)
	e, listed := d.entries[remote.String()]
	d.mu.Unlock()
	if listed && e.active(time.Now()) {
		return e, true
	}
	if strings.Contains(addr, "/p2p-circuit") {
		return denyEntry{}, false
	}
	if p := strings.Split(addr, "/"); len(p) > 2 && (p[1] == "ip4" || p[1] == "ip6") {
		return n.ipDenial(net.ParseIP(p[2]))
	}
	return denyEntry{}, false
}

// denyMsg is the refusal for a peer deny.txt lists: msgDenied, which clients
// already treat as "ask another server", then the reason and the end of a
// suspension when the owner gave them.
func denyMsg(e denyEntry) string {
	msg := msgDenied
	if e.reason != "" {
		msg += ": " + e.reason
	}
	if !e.until.IsZero() {
		msg += " (suspended until " + e.until.UTC().Format("2006-01-02 15:04") + " UTC)"
	}
	return msg
}
