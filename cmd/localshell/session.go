package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bhassan89/localshell/internal/audit"
	"github.com/bhassan89/localshell/internal/identity"
	"github.com/bhassan89/localshell/internal/pin"
	"github.com/bhassan89/localshell/internal/policy"
	"github.com/bhassan89/localshell/internal/proxy"
)

// rootResolver learns the sandbox root PID after the command starts.
type rootResolver struct {
	sys  identity.System
	root atomic.Int64
}

func (r *rootResolver) Lookup(client, server netip.AddrPort) ([]identity.Process, error) {
	root := int(r.root.Load())
	if root == 0 {
		return nil, fmt.Errorf("sandbox not started")
	}
	return (&identity.Resolver{Sys: r.sys, Root: root}).Lookup(client, server)
}

// session is the platform-independent part of `run`: policy, proxy, audit
// and reloads.
type session struct {
	opts   runOpts
	pol    *policy.Policy
	state  *proxy.State
	proxy  *proxy.Proxy
	ids    *rootResolver
	audit  *audit.Logger
	stderr io.Writer
	close  []func()
}

func newSession(o runOpts, sys identity.System, stderr io.Writer) (*session, error) {
	pol, err := policy.LoadFile(o.policyPath, policy.Options{L4Only: o.l4})
	if err != nil {
		return nil, err
	}
	for _, w := range pol.Warnings {
		fmt.Fprintf(stderr, "localshell: warning: %s\n", w)
	}
	s := &session{opts: o, pol: pol, stderr: stderr, ids: &rootResolver{sys: sys}}
	if o.auditLog != "" {
		f, err := os.OpenFile(o.auditLog, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		s.close = append(s.close, func() { f.Close() })
		s.audit = audit.New(f)
	}
	s.state = proxy.NewState(pol)
	s.proxy = proxy.New(proxy.Config{
		State:    s.state,
		Identity: s.ids,
		Pins:     pin.New(),
		Audit:    s.audit,
		Denied:   func(msg string) { fmt.Fprintf(stderr, "localshell: %s\n", msg) },
	})
	if err := s.proxy.Listen(); err != nil {
		return nil, err
	}
	s.close = append(s.close, func() { s.proxy.Close() })
	return s, nil
}

func (s *session) Close() {
	for i := len(s.close) - 1; i >= 0; i-- {
		s.close[i]()
	}
}

// proxyEnv returns env with every proxy variable replaced by the sandbox
// proxy. Programs that ignore these variables cannot connect at all.
func proxyEnv(env []string, port int) []string {
	var out []string
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToLower(k) {
		case "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy":
			continue
		}
		out = append(out, kv)
	}
	httpProxy := fmt.Sprintf("http://127.0.0.1:%d", port)
	socks := fmt.Sprintf("socks5h://127.0.0.1:%d", port)
	return append(out,
		"HTTP_PROXY="+httpProxy, "http_proxy="+httpProxy,
		"HTTPS_PROXY="+httpProxy, "https_proxy="+httpProxy,
		"ALL_PROXY="+socks, "all_proxy="+socks,
		"NO_PROXY=", "no_proxy=",
	)
}

// wait runs cmd to completion, forwarding signals and reloading the policy.
// It returns the child's exit code (128+signal when killed).
func (s *session) wait(cmd *exec.Cmd) (int, error) {
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	s.ids.root.Store(int64(cmd.Process.Pid))

	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(sigs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			select {
			case sig := <-sigs:
				cmd.Process.Signal(sig)
			case <-ctx.Done():
				return
			}
		}
	}()
	go s.watch(ctx, time.Second)

	err := cmd.Wait()
	if err == nil {
		return 0, nil
	}
	if ee, ok := err.(*exec.ExitError); ok {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ee.ExitCode(), nil
	}
	return 0, err
}

// watch polls the policy file. Only network_policies (and middlewares) are
// live; an invalid reload keeps the current generation.
func (s *session) watch(ctx context.Context, every time.Duration) {
	last := fileDigest(s.opts.policyPath)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d := fileDigest(s.opts.policyPath)
		if d == nil || bytes.Equal(d, last) {
			continue
		}
		last = d
		s.reload()
	}
}

func (s *session) reload() {
	cur, gen := s.state.Get()
	next, err := policy.LoadFile(s.opts.policyPath, policy.Options{L4Only: s.opts.l4})
	if err != nil {
		fmt.Fprintf(s.stderr, "localshell: policy reload rejected, keeping generation %d: %v\n", gen, err)
		s.audit.Log(audit.Record{Event: "policy_reload", Decision: "rejected", Reason: err.Error(), PolicyGeneration: gen})
		return
	}
	if policy.StartupFieldsDiffer(cur, next) {
		fmt.Fprintln(s.stderr, "localshell: filesystem_policy, landlock and process changes apply at the next start; reloading network rules only")
	}
	gen = s.state.Swap(cur.WithNetwork(next))
	fmt.Fprintf(s.stderr, "localshell: policy reloaded, generation %d\n", gen)
	s.audit.Log(audit.Record{Event: "policy_reload", Decision: "applied", PolicyGeneration: gen})
}

func fileDigest(path string) []byte {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	h := sha256.Sum256(b)
	return h[:]
}
