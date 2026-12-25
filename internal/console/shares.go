package console

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// refusal explains why something shared was not given. It speaks of the
// caller's own person and tenant only: that the console as a whole is busy is
// all it says of anybody else.
type refusal struct {
	status  int
	code    string
	message string
	retry   int // seconds
}

func (e *refusal) Error() string { return "console: " + e.message }

func (e *refusal) send(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(e.retry))
	fail(w, e.status, e.code, e.message)
}

// shares divides a fixed number of places, and optionally bytes, so that
// neither one tenant nor one principal can have them all. A principal counts
// by its id, whatever key or session it uses and whichever tenant it is in.
type shares struct {
	what                     string // "downloads", for the messages
	total, tenant, principal int
	public                   int // for requests of nobody signed in, tenant ""
	bytes, tenantBytes       int64
	retry                    int

	mu          sync.Mutex
	used        int
	usedBytes   int64
	byTenant    map[string]int
	byPrincipal map[string]int
	tenantKeeps map[string]int64
}

func newShares(what string, total, tenant, principal, retry int) *shares {
	return &shares{
		what: what, total: total, tenant: tenant, principal: principal, retry: retry,
		byTenant: map[string]int{}, byPrincipal: map[string]int{}, tenantKeeps: map[string]int64{},
	}
}

// Request slots bound what is computed at once. Where there are several tenants
// one of them cannot have every slot, and requests before a sign-in never can.
func newRequestShares(tenants []string) *shares {
	out := newShares("requests", 8, 8, 8, 1)
	if len(tenants) > 1 {
		out.tenant, out.principal = 6, 6
	}
	out.public = 4
	return out
}

// newStreamShares bounds live streams, which last as long as a page is open.
func newStreamShares(what string, tenants []string) *shares {
	out := newShares(what, 16, 16, 8, 30)
	if len(tenants) > 1 {
		out.tenant = 12
	}
	return out
}

func (s *shares) busy() *refusal {
	return &refusal{503, "unavailable", "the console is busy; try again shortly", s.retry}
}

func (s *shares) full(who string, n int) *refusal {
	return &refusal{429, "too_many_requests", fmt.Sprintf("%s %d %s in progress; try again when one has finished", who, n, s.what), s.retry}
}

// place is one share taken; leave may be called more than once.
type place struct {
	from              *shares
	tenant, principal string
	bytes             int64
	gone              bool
}

func (s *shares) take(tenant, principal string) (*place, *refusal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case tenant == "":
		if s.byTenant[""] >= s.public || s.used >= s.total {
			return nil, s.busy()
		}
	case s.byPrincipal[principal] >= s.principal:
		return nil, s.full("you already have", s.principal)
	case s.byTenant[tenant] >= s.tenant:
		return nil, s.full("this tenant already has", s.tenant)
	case s.used >= s.total:
		return nil, s.busy()
	}
	s.used++
	s.byTenant[tenant]++
	s.byPrincipal[principal]++
	return &place{from: s, tenant: tenant, principal: principal}, nil
}

// keep adds bytes held for this place until it is left.
func (p *place) keep(n int64) *refusal {
	s := p.from
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.tenantKeeps[p.tenant]+n > s.tenantBytes:
		return &refusal{429, "too_many_requests", "the " + s.what + " in progress for this tenant are too large to start this one too; try again when one has finished", s.retry}
	case s.usedBytes+n > s.bytes:
		return s.busy()
	}
	s.usedBytes += n
	s.tenantKeeps[p.tenant] += n
	p.bytes += n
	return nil
}

func (p *place) leave() {
	s := p.from
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.gone {
		return
	}
	p.gone = true
	s.used--
	s.usedBytes -= p.bytes
	drop(s.byTenant, p.tenant, 1)
	drop(s.byPrincipal, p.principal, 1)
	drop(s.tenantKeeps, p.tenant, p.bytes)
}

func drop[N int | int64](counts map[string]N, key string, n N) {
	if counts[key] -= n; counts[key] <= 0 {
		delete(counts, key)
	}
}

func (s *shares) empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used == 0 && s.usedBytes == 0 && len(s.byTenant)+len(s.byPrincipal)+len(s.tenantKeeps) == 0
}

// workshop admits short work that needs processor time and memory: a few at
// once, one of each tenant, the rest waiting in turn for a moment. The work
// never waits for a client.
type workshop struct {
	room  chan struct{}
	queue *shares
	wait  time.Duration

	mu      sync.Mutex
	benches map[string]chan struct{}
}

func newWorkshop(what string, room int) *workshop {
	return &workshop{
		room: make(chan struct{}, room), queue: newShares(what, 6, 3, 2, 5), wait: 5 * time.Second, benches: map[string]chan struct{}{},
	}
}

// bench is the one place of a tenant. Tenants are declared, so there are few.
func (w *workshop) bench(tenant string) chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.benches[tenant] == nil {
		w.benches[tenant] = make(chan struct{}, 1)
	}
	return w.benches[tenant]
}

func (w *workshop) enter(ctx context.Context, tenant, principal string) (func(), *refusal) {
	turn, refused := w.queue.take(tenant, principal)
	if refused != nil {
		return nil, refused
	}
	ctx, cancel := context.WithTimeout(ctx, w.wait)
	defer cancel()
	bench := w.bench(tenant)
	select {
	case bench <- struct{}{}:
	case <-ctx.Done():
		turn.leave()
		return nil, w.queue.busy()
	}
	select {
	case w.room <- struct{}{}:
	case <-ctx.Done():
		<-bench
		turn.leave()
		return nil, w.queue.busy()
	}
	return sync.OnceFunc(func() {
		<-w.room
		<-bench
		turn.leave()
	}), nil
}
