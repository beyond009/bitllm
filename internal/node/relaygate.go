package node

import (
	"log"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/pb"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
)

// relayGate decides which reservations a public node's relay service takes.
//
// A seed has room for a fixed number of reservations, and on an open network
// anyone may take one: a burst of new or hostile node ids can fill the table.
// A NATed server whose reservation then lapses cannot renew it, and nobody
// outside its network can reach it until a slot frees. So the operator names
// the servers that must stay reachable (--relay-priority), and the gate keeps
// one slot for each: everyone else shares the rest. A priority server's
// reservation also counts while the gate decides whether the shared slots are
// full, which only makes it stricter. A peer that already holds a reservation
// may always renew it, so the gate never evicts anyone.
//
// The relay counts its reservations but does not expose the count, so the gate
// also stands in as the relay's metrics tracer, where every reservation that
// opens or closes is reported. It logs refusals, at most once a minute, so an
// operator can see when the table is full.
type relayGate struct {
	priority map[peer.ID]bool
	limit    int           // reservations open to peers not in priority
	ttl      time.Duration // how long a reservation lasts without renewal

	mu        sync.Mutex
	active    int                   // reservations held now, from the relay's reports
	held      map[peer.ID]time.Time // peers we let reserve, until when, to tell a renewal
	refused   int                   // refused since the last log line, by the gate
	full      int                   // refused since the last log line, by the relay's own limits
	lastLog   time.Time
	lastPrune time.Time
	now       func() time.Time
}

var _ relay.ACLFilter = (*relayGate)(nil)
var _ relay.MetricsTracer = (*relayGate)(nil)

func newRelayGate(priority map[peer.ID]bool, limit int, ttl time.Duration) *relayGate {
	return &relayGate{priority: priority, limit: limit, ttl: ttl, held: map[peer.ID]time.Time{}, now: time.Now}
}

// AllowReserve lets a priority server, a renewal, or anyone while the shared
// slots last.
func (g *relayGate) AllowReserve(p peer.ID, _ ma.Multiaddr) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	g.pruneLocked(now)
	if exp, ok := g.held[p]; g.priority[p] || (ok && now.Before(exp)) || g.active < g.limit {
		g.held[p] = now.Add(g.ttl)
		return true
	}
	g.refused++
	g.logLocked(now)
	return false
}

func (g *relayGate) AllowConnect(peer.ID, ma.Multiaddr, peer.ID) bool { return true }

func (g *relayGate) ReservationAllowed(isRenewal bool) {
	if isRenewal {
		return
	}
	g.mu.Lock()
	g.active++
	g.mu.Unlock()
}

func (g *relayGate) ReservationClosed(cnt int) {
	g.mu.Lock()
	g.active = max(g.active-cnt, 0)
	g.mu.Unlock()
}

func (g *relayGate) ReservationRequestHandled(status pb.Status) {
	if status != pb.Status_RESERVATION_REFUSED {
		return
	}
	g.mu.Lock()
	g.full++
	g.logLocked(g.now())
	g.mu.Unlock()
}

func (g *relayGate) RelayStatus(bool)                   {}
func (g *relayGate) ConnectionOpened()                  {}
func (g *relayGate) ConnectionClosed(time.Duration)     {}
func (g *relayGate) ConnectionRequestHandled(pb.Status) {}
func (g *relayGate) BytesTransferred(int)               {}

func (g *relayGate) logLocked(now time.Time) {
	if now.Sub(g.lastLog) < time.Minute {
		return
	}
	log.Printf("relay: refused %d reservations (shared slots full: %d held, %d shared, %d kept for priority servers) and %d at the relay's own limits",
		g.refused, g.active, g.limit, len(g.priority), g.full)
	g.refused, g.full, g.lastLog = 0, 0, now
}

// pruneLocked forgets peers whose reservation has run out, every few minutes.
func (g *relayGate) pruneLocked(now time.Time) {
	if now.Sub(g.lastPrune) < 5*time.Minute {
		return
	}
	for p, exp := range g.held {
		if !now.Before(exp) {
			delete(g.held, p)
		}
	}
	g.lastPrune = now
}
