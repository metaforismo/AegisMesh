package console

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/metaforismo/aegismesh/internal/console/audit"
	"github.com/metaforismo/aegismesh/internal/console/auth"
)

func (s *Server) validHost(host string) bool {
	if len(host) > 255 || strings.ContainsAny(host, "\r\n/@\\") {
		return false
	}

	hostname, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}

	configured, _, _ := net.SplitHostPort(s.cfg.Listen)
	_, actualPort, _ := net.SplitHostPort(s.Addr())
	if port != actualPort {
		return false
	}

	if strings.EqualFold(hostname, configured) && hostname != "" {
		return true
	}

	ip := net.ParseIP(hostname)
	return strings.EqualFold(hostname, "localhost") || ip != nil && ip.IsLoopback()
}

func (s *Server) validOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}

	parsedOrigin, err := url.Parse(origin)
	scheme := "http"
	if s.cfg.TLSCertFile != "" {
		scheme = "https"
	}

	return err == nil &&
		parsedOrigin.Scheme == scheme &&
		strings.EqualFold(parsedOrigin.Host, r.Host) &&
		parsedOrigin.User == nil &&
		parsedOrigin.RawQuery == "" &&
		parsedOrigin.Fragment == "" &&
		parsedOrigin.Path == ""
}

// ServeHTTP checks authority and request bounds before dispatching any API or asset request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", CSP)
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
	}

	if !s.validHost(r.Host) {
		s.requests.Inc("rejected")
		fail(w, 421, "invalid_argument", "Host does not match console authority")
		return
	}

	if len(r.URL.RequestURI()) > 8192 {
		s.requests.Inc("rejected")
		fail(w, 400, "invalid_argument", "request URI exceeds limit")
		return
	}

	select {
	case <-s.done:
		fail(w, 503, "unavailable", "console is shutting down")
		return
	default:
	}

	// ServeMux redirects cleaned paths; reject traversal before that normalization.
	for _, segment := range strings.Split(r.URL.Path, "/") {
		if segment == "." || segment == ".." {
			fail(w, 404, "not_found", "route not found")
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func remote(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}

	return host
}

func (s *Server) record(r *http.Request, principal auth.Principal, action, target, outcome string) error {
	return s.recordDetail(r, principal, action, target, outcome, "")
}

func (s *Server) recordDetail(r *http.Request, principal auth.Principal, action, target, outcome, detail string) error {
	view := s
	if principal.Tenant != "" {
		view = s.views[principal.Tenant]
	} else if s.tenantID == "" {
		view = s.views[s.cfg.LocalTenant]
	}
	if view == nil {
		return audit.ErrAudit
	}
	log := view.audit
	if principal.Tenant == "" && s.unassignedAudit != nil {
		log = s.unassignedAudit
	}
	return appendAudit(log, r, principal, action, target, outcome, detail)
}

// recordLocal appends instance administration to the local tenant's chain,
// whichever tenant the administrator's session is active in.
func (s *Server) recordLocal(r *http.Request, principal auth.Principal, action, target, outcome, detail string) error {
	view := s.views[s.cfg.LocalTenant]
	if view == nil {
		return audit.ErrAudit
	}
	return appendAudit(view.audit, r, principal, action, target, outcome, detail)
}

// appendAudit writes only console-authored action names, validated identifiers
// and bounded details: never tokens, digests, session ids or request bodies.
func appendAudit(log *audit.Log, r *http.Request, principal auth.Principal, action, target, outcome, detail string) error {
	return log.Append(audit.Record{
		Issuer:  principal.Issuer,
		Subject: principal.Subject,
		ActorID: principal.ID,
		Actor:   truncate(principal.Name, 64),
		Role:    principal.Role,
		Action:  action,
		Target:  truncate(target, 128),
		Outcome: outcome,
		Remote:  remote(r),
		Detail:  truncate(detail, 256),
	})
}

// truncate cuts at a rune boundary so bounded audit fields never fail an append.
func truncate(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

type caller struct {
	session auth.Session
	id      string
	cookie  bool
	// expires is the managed key's absolute expiry for bearer callers (zero for config tokens).
	expires time.Time
	// release gives back the request slot before the end of the handler, for
	// answers that are sent at the pace of the client.
	release func()
}

func (s *Server) caller(r *http.Request) (caller, bool) {
	if header := r.Header.Get("Authorization"); header != "" {
		if !s.cfg.TokenEnabled() {
			return caller{}, false
		}
		if !strings.HasPrefix(header, "Bearer ") {
			return caller{}, false
		}
		principal, expires, ok := s.auth.AuthenticateUntil(strings.TrimPrefix(header, "Bearer "))
		return caller{session: auth.Session{
			Principal: principal, Tenant: principal.Tenant, Tenants: principal.Tenants,
		}, expires: expires}, ok
	}

	credentials, err := r.Cookie(CookieName)
	if err != nil {
		return caller{}, false
	}

	session, ok := s.auth.Session(credentials.Value)
	return caller{
		session: session,
		id:      credentials.Value,
		cookie:  true,
	}, ok
}

func (s *Server) route(spec routeSpec) {
	pattern, perm, group := spec.pattern, spec.perm, spec.group
	local := spec.local || group == "admin" || group == "system"
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		s.requests.Inc(group)
		switch group {
		case "meta", "session", "sensors", "rules", "node":
			if _, ok := query(w, r); !ok {
				return
			}
		}
		view := s
		credentials := caller{}
		if perm != permPublic {
			var ok bool
			bearer := r.Header.Get("Authorization") != ""
			if bearer && !s.auth.LoginAvailable("bearer:"+remote(r)) {
				s.failures.Inc()
				w.Header().Set("Retry-After", "60")
				fail(w, 429, "rate_limited", "authentication attempt limit reached")
				return
			}
			credentials, ok = s.caller(r)
			if !ok {
				if bearer && !s.auth.AllowLogin("bearer:"+remote(r)) {
					w.Header().Set("Retry-After", "60")
					fail(w, 429, "rate_limited", "authentication attempt limit reached")
					return
				}
				s.failures.Inc()
				fail(w, 401, "unauthenticated", "valid operator authentication is required")
				return
			}
			view = s.views[credentials.session.Principal.Tenant]
			if view == nil {
				fail(w, 401, "unauthenticated", "tenant unavailable")
				return
			}
			// Local node identity exists only in local_tenant, including for administrators.
			if group == "node" && view.tenantID != s.cfg.LocalTenant {
				fail(w, 404, "not_found", "node not found")
				return
			}
			// Permissions resolve from the role on every request, so role edits
			// apply to existing sessions and keys at their next request.
			if perm != permAuthenticated && !s.grants(credentials.session.Principal).has(perm) {
				if s.record(r, credentials.session.Principal, "authz.denied", "", "denied") != nil {
					fail(w, 503, "unavailable", "audit trail is unavailable")
					return
				}
				fail(w, 403, "forbidden", "operator role does not grant this action")
				return
			}
			// Instance administration needs membership of the local tenant, not
			// only an administrative permission in some partition.
			if local && !slices.Contains(credentials.session.Principal.Tenants, s.cfg.LocalTenant) {
				if s.record(r, credentials.session.Principal, "authz.denied", "", "denied") != nil {
					fail(w, 503, "unavailable", "audit trail is unavailable")
					return
				}
				fail(w, 403, "forbidden", "administration requires membership of the local tenant")
				return
			}
			if r.Method != "GET" &&
				r.Method != "HEAD" &&
				credentials.cookie &&
				(!auth.CSRF(r.Header.Get("X-AegisMesh-CSRF"), credentials.session.CSRFToken) ||
					!s.validOrigin(r)) {
				if s.record(r, credentials.session.Principal, "authz.denied", "", "denied") != nil {
					fail(w, 503, "unavailable", "audit trail is unavailable")
					return
				}
				fail(w, 403, "forbidden", "CSRF token or Origin is invalid")
				return
			}
		}
		acceptsBody := r.Method == "POST" &&
			(group == "session" ||
				group == "investigations" || group == "fleet-tokens" || group == "me" || group == "admin" ||
				group == "notifications") ||
			r.Method == "PATCH" &&
				(group == "investigations" || group == "admin") ||
			r.Method == "PUT" && (group == "me" || group == "admin")
		if !acceptsBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
			fail(w, 400, "invalid_argument", "this endpoint does not accept a request body")
			return
		}
		serve := func(w http.ResponseWriter) {
			// Routes beyond what a built-in viewer holds write audit records, so
			// they need a ready audit trail before running.
			audited := perm != permPublic && perm != permAuthenticated && !viewerHolds(perm)
			if (audited || (group == "me" || group == "notifications") && r.Method != "GET") && !view.audit.Ready() ||
				group == "admin" && !s.views[s.cfg.LocalTenant].audit.Ready() {
				fail(w, 503, "unavailable", "audit trail requires inspection and restart")
				return
			}
			spec.handle(view, w, r, credentials)
		}
		// Long-lived streams have places of their own instead of request slots.
		if group == "stream" || group == "notification-stream" {
			serve(w)
			return
		}
		principal := credentials.session.Principal
		open, refused := s.open.take(principal.Tenant, principal.ID)
		if refused != nil {
			refused.send(w)
			return
		}
		defer open.leave()
		if acceptsBody {
			receiveBody(r)
		}
		slot, refused := s.slots.take(principal.Tenant, principal.ID)
		if refused != nil {
			refused.send(w)
			return
		}
		credentials.release = slot.leave
		held := &heldResponse{w: w}
		func() {
			defer slot.leave()
			serve(held)
		}()
		held.flush(r, open)
	})
}
