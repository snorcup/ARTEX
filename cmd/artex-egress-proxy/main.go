package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	// The task's scope file lives beside the audit log in the proxy-only task
	// directory. The runner rewrites it whenever the approved scope changes; the
	// environment values above stay the initial scope so a container without the
	// file behaves exactly as before.
	scopePath := strings.TrimSpace(os.Getenv("ARTEX_SCOPE_FILE"))
	if scopePath == "" {
		if logPath != "" {
			scopePath = filepath.Join(filepath.Dir(logPath), sandbox.ScopeFileName)
		} else if taskID != "" {
			scopePath = fmt.Sprintf("/app/data/tasks/%s/%s", taskID, sandbox.ScopeFileName)
		}
	}
	reloadInterval := time.Duration(envInt("ARTEX_SCOPE_RELOAD_MS", int(sandbox.DefaultScopeReloadInterval/time.Millisecond))) * time.Millisecond

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)
	if scopePath != "" {
		watcher, err := sandbox.NewScopeWatcher(scopePath, policy)
		if err != nil {
			log.Fatalf("[egress-proxy] scope watcher: %v", err)
		}
		proxy.Scope = watcher
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if proxy.Scope != nil {
		go proxy.Scope.Watch(ctx, reloadInterval)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	dnsPort := envInt("ARTEX_DNS_PORT", 0)
	dnsAddr := ""
	if dnsPort > 0 {
		dnsAddr = fmt.Sprintf(":%d", dnsPort)
	}
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s dns=%s domains=%d cidrs=%d scope_file=%s reload=%s",
		taskID, httpAddr, socksAddr, dnsAddr, len(domains), len(cidrs), scopePath, reloadInterval)
	// The DNS listener answers the worker's resolver on the task network with
	// exactly the names the policy allows and NXDOMAIN for everything else. It
	// is container-internal; no host port is published for it. A failure here
	// must not take the HTTP/SOCKS proxies down, so it is logged, not fatal.
	//
	// The resolver reads the policy per query through the same live source the
	// proxies dial with, so a scope reload in place reaches DNS as well instead
	// of only the HTTP/SOCKS path.
	if dnsAddr != "" {
		policyFn := func() *sandbox.EgressPolicy {
			if proxy.Scope != nil {
				if p := proxy.Scope.Current(); p != nil {
					return p
				}
			}
			return policy
		}
		go func() {
			if err := sandbox.ListenAndServeDNS(ctx, dnsAddr, policyFn, logger); err != nil {
				log.Printf("[egress-proxy] dns listener %s: %v", dnsAddr, err)
			}
		}()
	}
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
