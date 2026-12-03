package devtunnel

import (
	"context"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

const lease = 15 * time.Second
const maxProjects = 32
const registrationWait = 6 * time.Second

type Request struct {
	Action          string `json:"action"`
	Boot            string `json:"boot"`
	ProjectID       string `json:"projectId"`
	Domain          string `json:"domain"`
	Target          string `json:"target"`
	Server          string `json:"server"`
	Token           string `json:"token"`
	CAPem           string `json:"caPem"`
	DurationSeconds int64  `json:"durationSeconds"`
	Revision        int64  `json:"revision"`
	RequestID       string `json:"requestId"`
}
type ProjectStatus struct {
	State     string `json:"state"`
	ExpiresAt int64  `json:"expiresAt"`
}
type Status struct {
	Enabled        bool                     `json:"enabled"`
	Isolated       bool                     `json:"isolated"`
	Targets        []string                 `json:"targets"`
	Projects       map[string]ProjectStatus `json:"projects"`
	Revision       int64                    `json:"revision"`
	Boot           string                   `json:"boot"`
	LeaseExpiresAt int64                    `json:"leaseExpiresAt"`
}
type pendingProbe struct {
	target string
	cancel context.CancelFunc
}

type running struct {
	child                  child
	state                  string
	server, target, domain string
	until                  time.Time
}

var errStale = errors.New("stale control request")
var errInvalid = errors.New("invalid control request")
var errDisabled = errors.New("tunnel disabled")
var errBusy = errors.New("runner busy")
var errLease = errors.New("heartbeat required")
var errProbe = errors.New("target probe failed")
var errStopped = errors.New("runner stopping")

type runner struct {
	mu              sync.Mutex
	store           policyStore
	launch          launcher
	now             func() time.Time
	probe           func(context.Context, string) error
	boot            string
	resetRev, rev   int64
	until           time.Time
	enabled, closed bool
	projects        map[string]*running
	pending         map[string]pendingProbe
	seen            map[string]struct{}
	retired         map[string]bool
	persist         func(string, int64) error
}

func newRunner(s policyStore) *runner {
	return &runner{store: s, launch: startFRPC, now: time.Now, probe: targetProbe, projects: map[string]*running{}, pending: map[string]pendingProbe{}, seen: map[string]struct{}{}, retired: map[string]bool{}}
}
func validID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
func active(p *running) bool {
	select {
	case <-p.child.done():
		return false
	default:
		return true
	}
}
func (r *runner) kill(id string) {
	if p := r.projects[id]; p != nil {
		p.state = "closing"
		p.child.stop()
		if !active(p) {
			delete(r.projects, id)
		}
	}
}
func (r *runner) revoke() {
	r.enabled = false
	for id := range r.projects {
		r.kill(id)
	}
	for _, p := range r.pending {
		p.cancel()
	}
}
func (r *runner) inspect() (policy, bool) {
	now := r.now()
	p, _, e := r.store.load(now)
	if e != nil || !now.Before(r.until) {
		r.revoke()
	}
	if p.Server == "" {
		r.enabled = false
	}
	for _, probe := range r.pending {
		if !p.permitsTarget(probe.target) {
			probe.cancel()
		}
	}
	for id, j := range r.projects {
		if !active(j) {
			delete(r.projects, id)
			continue
		}
		if !p.permits(j.server, j.target) || !now.Before(j.until) {
			r.kill(id)
		}
	}
	return p, e == nil
}
func (r *runner) snapshot(p policy, isolated bool) Status {
	s := Status{Enabled: r.enabled, Isolated: isolated, Targets: append([]string{}, p.Targets...), Projects: map[string]ProjectStatus{}, Revision: r.rev, Boot: r.boot}
	if !r.until.IsZero() {
		s.LeaseExpiresAt = r.until.Unix()
	}
	sort.Strings(s.Targets)
	for id, j := range r.projects {
		s.Projects[id] = ProjectStatus{j.state, j.until.Unix()}
	}
	return s
}
func (r *runner) watch(ctx context.Context) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.shutdown()
			return
		case <-t.C:
			r.mu.Lock()
			r.inspect()
			r.mu.Unlock()
		}
	}
}
func (r *runner) shutdown() { r.mu.Lock(); r.closed = true; r.revoke(); r.mu.Unlock() }
func (r *runner) control(ctx context.Context, q Request) (Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if q.Action != "close" && q.Action != "disable" && ctx.Err() != nil {
		return Status{}, errStale
	}
	p, isolated := r.inspect()
	if r.closed {
		return Status{}, errStopped
	}
	if q.Action == "status" {
		if q.Boot != "" && q.Boot != r.boot {
			return Status{}, errStale
		}
		return r.snapshot(p, isolated), nil
	}
	if !validID(q.Boot) || !validID(q.RequestID) || q.Revision <= 0 {
		return Status{}, errInvalid
	}
	if q.Action == "reset" {
		if q.Boot == r.boot || r.retired[q.Boot] || q.Revision <= r.resetRev {
			return Status{}, errStale
		}
		r.revoke()
		r.until = time.Time{}
		if len(r.retired) >= 8192 {
			return Status{}, errBusy
		}
		if r.persist != nil && r.persist(q.Boot, q.Revision) != nil {
			r.closed = true
			return Status{}, errStopped
		}
		if r.boot != "" {
			r.retired[r.boot] = true
		}
		r.boot = q.Boot
		r.resetRev = q.Revision
		r.rev = q.Revision
		r.seen = map[string]struct{}{q.RequestID: {}}
		return r.snapshot(p, isolated), nil
	}
	if q.Boot != r.boot || q.Revision <= r.rev {
		return Status{}, errStale
	}
	if _, ok := r.seen[q.RequestID]; ok {
		return Status{}, errStale
	}
	if len(r.seen) >= 65536 { // No new admissions until the controller rotates its boot. Revocations still work.
		r.revoke()
		if q.Action != "disable" && q.Action != "close" {
			return Status{}, errBusy
		}
	} else {
		r.seen[q.RequestID] = struct{}{}
	}
	r.rev = q.Revision
	switch q.Action {
	case "heartbeat":
		r.until = r.now().Add(lease)
	case "disable":
		r.revoke()
	case "close":
		if !validID(q.ProjectID) {
			return Status{}, errInvalid
		}
		r.kill(q.ProjectID)
	case "enable":
		if !isolated || p.Server == "" {
			return Status{}, errPolicy
		}
		if !r.now().Before(r.until) {
			return Status{}, errLease
		}
		r.enabled = true
	case "probe":
		if !isolated || !p.permitsTarget(q.Target) {
			return Status{}, errPolicy
		}
		if !r.now().Before(r.until) {
			return Status{}, errLease
		}
		if q.Server != "" || q.Token != "" || q.CAPem != "" {
			return Status{}, errInvalid
		}
		return r.probeLocked(ctx, q)
	case "open":
		if !isolated || !p.permits(q.Server, q.Target) {
			return Status{}, errPolicy
		}
		if !r.now().Before(r.until) {
			return Status{}, errLease
		}
		// No global arming switch: each project carries its own duration.
		if !validCredentials(q) {
			return Status{}, errInvalid
		}
		if !validID(q.ProjectID) || !validDomain(q.Domain) || q.DurationSeconds < 1 || q.DurationSeconds > 86400 {
			return Status{}, errInvalid
		}
		if len(r.projects) >= maxProjects || r.projects[q.ProjectID] != nil {
			return Status{}, errBusy
		}
		for _, j := range r.projects {
			if j.domain == q.Domain {
				return Status{}, errBusy
			}
		}
		return r.openLocked(ctx, q)
	default:
		return Status{}, errInvalid
	}
	return r.snapshot(p, isolated), nil
}
func (r *runner) openLocked(ctx context.Context, q Request) (Status, error) {
	c, e := r.launch(q)
	if e != nil {
		return Status{}, errProcess
	}
	j := &running{c, "opening", q.Server, q.Target, q.Domain, r.now().Add(time.Duration(q.DurationSeconds) * time.Second)}
	r.projects[q.ProjectID] = j
	r.mu.Unlock()
	timer := time.NewTimer(registrationWait)
	defer timer.Stop()
	registered := false
	select {
	case <-c.ready():
		registered = true
	case <-c.done():
	case <-ctx.Done():
	case <-timer.C:
	}
	r.mu.Lock()
	p, isolated := r.inspect()
	if !registered || ctx.Err() != nil || r.projects[q.ProjectID] != j || j.state != "opening" || !active(j) || !r.enabled || q.Boot != r.boot || !isolated {
		if r.projects[q.ProjectID] == j {
			r.kill(q.ProjectID)
		}
		return Status{}, errProcess
	}
	j.state = "open"
	return r.snapshot(p, isolated), nil
}
func (r *runner) probeLocked(ctx context.Context, q Request) (Status, error) {
	if len(r.pending) >= 4 {
		return Status{}, errBusy
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	key := q.Boot + ":" + q.RequestID
	r.pending[key] = pendingProbe{q.Target, cancel}
	r.mu.Unlock()
	e := r.probe(ctx, q.Target)
	r.mu.Lock()
	delete(r.pending, key)
	p, isolated := r.inspect()
	aborted := ctx.Err() != nil
	cancel()
	if e != nil || aborted || !isolated || !p.permitsTarget(q.Target) || !r.now().Before(r.until) || r.boot != q.Boot {
		return Status{}, errProbe
	}
	return r.snapshot(p, isolated), nil
}

// Only the exact numeric endpoint matched against the verified policy reaches
// this function. Never send application bytes, register a proxy, or dial a VPS.
func targetProbe(ctx context.Context, target string) error {
	c, e := (&net.Dialer{}).DialContext(ctx, "tcp4", target)
	if e != nil {
		return errProbe
	}
	return c.Close()
}
