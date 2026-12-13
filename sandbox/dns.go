package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// dnsAnswerTTL is the TTL of an answered A/AAAA record. It is short because the
// task's scope is what decided the answer: once a grant is revoked the proxy
// stops dialing the name, and a cached record must not outlive that for long.
const dnsAnswerTTL = 30

// dnsResolveTimeout bounds one upstream resolution triggered by a worker query.
const dnsResolveTimeout = 10 * time.Second

// DNSServer answers resolver queries from inside the task network with the same
// decision the egress proxy makes when it dials: a name the policy allows
// resolves to the address ResolveAndCheck pins, every other name is NXDOMAIN.
//
// The worker sits only on its internal task network, which has no upstream
// resolver, so without this listener a name-based tool (dig, host, nslookup,
// nmap) fails even for a domain that is in scope, while curl -x still works.
type DNSServer struct {
	// PolicyFn returns the policy to consult. It is read per query so a scope
	// reload becomes visible to the resolver without restarting the container.
	PolicyFn func() *EgressPolicy
	// Logger records each answer decision in the task's egress ledger.
	Logger *EgressLogger
}

// ServeDNS implements dns.Handler.
func (s *DNSServer) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	if req == nil {
		return
	}
	// Default reply: the name does not exist. An empty scope (no domains in the
	// policy) answers nothing, which is exactly this rcode.
	resp.SetRcode(req, dns.RcodeNameError)
	if len(req.Question) != 1 {
		_ = w.WriteMsg(resp)
		return
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		resp.Rcode = dns.RcodeSuccess
		_ = w.WriteMsg(resp)
		return
	}
	policy := (*EgressPolicy)(nil)
	if s.PolicyFn != nil {
		policy = s.PolicyFn()
	}
	if policy == nil {
		_ = w.WriteMsg(resp)
		return
	}

	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	ctx, cancel := context.WithTimeout(context.Background(), dnsResolveTimeout)
	defer cancel()

	addr, err := policy.ResolveAndCheck(ctx, name)
	if err != nil || !addr.IsValid() {
		s.log(name, "", "deny")
		_ = w.WriteMsg(resp)
		return
	}
	resp.Rcode = dns.RcodeSuccess
	switch {
	case q.Qtype == dns.TypeA && addr.Is4():
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: dnsAnswerTTL},
			A:   net.IP(addr.AsSlice()),
		})
	case q.Qtype == dns.TypeAAAA && addr.Is6():
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: dnsAnswerTTL},
			AAAA: net.IP(addr.AsSlice()),
		})
	}
	s.log(name, addr.String(), "allow")
	_ = w.WriteMsg(resp)
}

func (s *DNSServer) log(host, ip, decision string) {
	if s.Logger == nil {
		return
	}
	s.Logger.Log(EgressLogEntry{
		Host:       host,
		Port:       53,
		ResolvedIP: ip,
		Protocol:   "dns",
		Decision:   decision,
	})
}

// dnsListen binds the UDP and TCP sockets for one DNS listener address, both on
// the same port (TCP first, then UDP re-uses the assigned port), so a caller
// that passes ":0" gets one address serving both transports. It is separate
// from serveDNSSockets so a caller can learn the assigned port before serving.
func dnsListen(addr string) (net.PacketConn, net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("listen dns tcp %s: %w", addr, err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		return nil, nil, fmt.Errorf("listen dns udp %s: %w", ln.Addr().String(), err)
	}
	return pc, ln, nil
}

// serveDNSSockets serves DNS over the already-bound UDP and TCP sockets until
// ctx is cancelled or one of the servers fails.
func serveDNSSockets(ctx context.Context, pc net.PacketConn, ln net.Listener, handler dns.Handler) error {
	if pc == nil || ln == nil || handler == nil {
		return errors.New("dns: missing socket or handler")
	}
	udpSrv := &dns.Server{PacketConn: pc, Handler: handler}
	tcpSrv := &dns.Server{Listener: ln, Handler: handler}
	errCh := make(chan error, 2)
	go func() {
		if err := udpSrv.ActivateAndServe(); err != nil && ctx.Err() == nil {
			errCh <- err
		}
	}()
	go func() {
		if err := tcpSrv.ActivateAndServe(); err != nil && ctx.Err() == nil {
			errCh <- err
		}
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = udpSrv.ShutdownContext(shutdownCtx)
		_ = tcpSrv.ShutdownContext(shutdownCtx)
		return nil
	case err := <-errCh:
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
		return err
	}
}

// ListenAndServeDNS serves DNS over UDP and TCP on addr (usually ":53") backed
// by policyFn, answering only what the policy it returns allows and NXDOMAIN
// otherwise. policyFn is read per query, so a live scope reload reaches the
// resolver without restarting the container. The listener is container-internal:
// no host port is published for it.
func ListenAndServeDNS(ctx context.Context, addr string, policyFn func() *EgressPolicy, logger *EgressLogger) error {
	if policyFn == nil || policyFn() == nil {
		return errors.New("dns: nil egress policy")
	}
	pc, ln, err := dnsListen(addr)
	if err != nil {
		return err
	}
	handler := &DNSServer{PolicyFn: policyFn, Logger: logger}
	return serveDNSSockets(ctx, pc, ln, handler)
}
