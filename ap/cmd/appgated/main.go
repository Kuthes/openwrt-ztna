package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/grant"
	"github.com/openwrt-appgate/appgate/internal/nft"
	"github.com/openwrt-appgate/appgate/internal/policy"
	"github.com/openwrt-appgate/appgate/internal/proxy"
)

var version = "1.1.0"

func main() {
	cfgPath := flag.String("config", "/var/etc/appgate/config.json", "Path to runtime JSON config")
	printNFT := flag.Bool("print-nft", false, "Print generated nftables script to stdout and exit")
	applyNFT := flag.Bool("apply-nft", false, "Apply generated nftables table via `nft -f -` and exit")
	removeNFT := flag.Bool("remove-nft", false, "Delete AppGate nftables table via `nft -f -` and exit")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("appgated %s\n", version)
		return
	}

	logger := log.New(os.Stdout, "[appgated] ", log.LstdFlags)

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		logger.Fatalf("config error: %v", err)
	}

	if *printNFT {
		fmt.Print(nft.BuildTableScript(cfg))
		return
	}

	nftMgr := nft.NewManager(cfg, nft.CLIRunner{})
	defer nftMgr.Close()

	if *applyNFT {
		if err := nftMgr.ApplyTable(); err != nil {
			logger.Fatalf("apply nft failed: %v", err)
		}
		logger.Printf("applied nft table inet %s (tuple_mode=%s ipv6=%s)", cfg.NFTTable, cfg.TupleMode, cfg.IPv6Policy)
		return
	}
	if *removeNFT {
		if err := nftMgr.RemoveTable(); err != nil {
			logger.Fatalf("remove nft failed: %v", err)
		}
		logger.Printf("removed nft table inet %s", cfg.NFTTable)
		return
	}

	if cfg.ApplyNFTOnStart {
		if err := nftMgr.ApplyTable(); err != nil {
			logger.Fatalf("startup apply nft failed: %v", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	resolver := grant.NewResolver(time.Duration(cfg.DNSCacheTTLSec)*time.Second, nil)
	eng, err := policy.NewEngine(cfg, resolver.LookupIPv4)
	if err != nil {
		logger.Fatalf("policy engine init failed: %v", err)
	}
	eng.SetOnDeviceIP(func(profileName string, ips []string, ttlSec int) {
		if err := nftMgr.AddDeviceIPs(profileName, ips, ttlSec); err != nil {
			logger.Printf("device rule ip add failed (%s): %v", profileName, err)
		}
	})
	eng.SetOnBlockedIP(func(ips []string, ttlSec int) {
		if err := nftMgr.AddBlockedIPs(ips, ttlSec); err != nil {
			logger.Printf("web filter block ip add failed: %v", err)
		}
	})
	eng.SetOnDeviceBlockedIP(func(setName string, ips []string, ttlSec int) {
		if err := nftMgr.AddNamedBlockedIPs(setName, ips, ttlSec); err != nil {
			logger.Printf("device block ip add failed (%s): %v", setName, err)
		}
	})
	resolver.SetOnResolve(eng.RecordDNS)

	dialer := proxy.NewSafeDialer(cfg)
	dialer.SetOnResolve(eng.RecordDNS)

	if cfg.DNSLearn {
		go func() {
			eng.PreResolveExactDomains(ctx)
			ticker := time.NewTicker(4 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					eng.PreResolveExactDomains(ctx)
				}
			}
		}()
		if cfg.DNSMasqLogPath != "" {
			eng.StartDNSMasqTailer(ctx, cfg.DNSMasqLogPath)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	if cfg.GrantEnabled {
		grantAddr := fmt.Sprintf("0.0.0.0:%d", cfg.GrantPort)
		grantHandler := grant.NewHandler(cfg, nftMgr, resolver, nil, eng, logger)
		apiMux := http.NewServeMux()
		apiMux.HandleFunc("/api/v1/usage", proxy.DefaultUsageTracker.HandleUsage)
		apiMux.Handle("/", grantHandler)
		grantSrv := &http.Server{
			Addr:              grantAddr,
			Handler:           apiMux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		ln, err := net.Listen("tcp4", grantAddr)
		if err != nil {
			logger.Fatalf("grant listen %s failed: %v", grantAddr, err)
		}
		logger.Printf("Grant API listening on %s (tuple_mode=%s, accounts=%d)", grantAddr, cfg.TupleMode, len(cfg.EffectiveAccounts()))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := grantSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("grant server: %w", err)
			}
		}()
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = grantSrv.Shutdown(sctx)
		}()
	}

	if cfg.SOCKS5Enabled {
		socksAddr := fmt.Sprintf("0.0.0.0:%d", cfg.SOCKS5Port)
		ln, err := net.Listen("tcp4", socksAddr)
		if err != nil {
			logger.Fatalf("socks5 listen %s failed: %v", socksAddr, err)
		}
		socksSrv := proxy.NewSOCKS5Server(cfg, dialer, eng, logger)
		logger.Printf("SOCKS5 proxy listening on %s (dial_net=%s)", socksAddr, cfg.ProxyDialNetwork())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := socksSrv.Serve(ctx, ln); err != nil {
				errCh <- fmt.Errorf("socks5 server: %w", err)
			}
		}()
	}

	if cfg.HTTPProxyEnabled {
		httpAddr := fmt.Sprintf("0.0.0.0:%d", cfg.HTTPProxyPort)
		ln, err := net.Listen("tcp4", httpAddr)
		if err != nil {
			logger.Fatalf("http-proxy listen %s failed: %v", httpAddr, err)
		}
		httpProxyHandler := proxy.NewHTTPConnectServer(cfg, dialer, eng, logger)
		httpProxySrv := proxy.NewHTTPServer(httpAddr, httpProxyHandler)
		logger.Printf("HTTP CONNECT proxy listening on %s (tls=%v)", httpAddr, cfg.HTTPProxyTLS)
		wg.Add(1)
		go func() {
			defer wg.Done()
			var srvErr error
			if cfg.HTTPProxyTLS {
				srvErr = httpProxySrv.ServeTLS(ln, cfg.HTTPProxyCert, cfg.HTTPProxyKey)
			} else {
				srvErr = httpProxySrv.Serve(ln)
			}
			if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
				errCh <- fmt.Errorf("http proxy server: %w", srvErr)
			}
		}()
		go func() {
			<-ctx.Done()
			sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = httpProxySrv.Shutdown(sctx)
		}()
	}

	select {
	case <-ctx.Done():
		logger.Printf("shutting down")
	case err := <-errCh:
		logger.Printf("fatal server error: %v", err)
		stop()
	}

	wg.Wait()
	if cfg.ApplyNFTOnStart {
		_ = nftMgr.RemoveTable()
	}
}
