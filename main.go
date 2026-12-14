package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mattkiggen/void/blocker"
	"github.com/mattkiggen/void/dnsserver"
	"github.com/mattkiggen/void/stats"
	"github.com/mattkiggen/void/store"
	"github.com/mattkiggen/void/web"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	dnsAddr := flag.String("dns-addr", envOrDefault("VOID_DNS_ADDR", ":5300"), "DNS listen address (UDP and TCP)")
	httpAddr := flag.String("http-addr", envOrDefault("VOID_HTTP_ADDR", ":8080"), "Web UI and API listen address")
	dataDir := flag.String("data-dir", envOrDefault("VOID_DATA_DIR", "./data"), "Directory for SQLite database (void.db)")
	flag.Parse()

	st, err := store.New(*dataDir)
	if err != nil {
		log.Fatalf("failed to initialize store in %s: %v", *dataDir, err)
	}

	blk := blocker.New()
	col, err := stats.NewWithReadDB(st.DB(), st.ReadDB())
	if err != nil {
		_ = st.Close()
		log.Fatalf("failed to initialize stats in %s: %v", st.DBPath(), err)
	}
	dnsSrv := dnsserver.New(*dnsAddr, st, blk, col)
	webSrv := web.New(*httpAddr, *dnsAddr, st, blk, col, dnsSrv)

	if err := webSrv.RebuildBlocker(); err != nil {
		log.Fatalf("failed to load blocklists into blocker: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := dnsSrv.Start(ctx); err != nil {
		log.Fatalf("failed to start DNS server: %v", err)
	}

	// Background blocklist auto-refresh loop.
	go runAutoRefreshLoop(ctx, st, webSrv)

	errCh := make(chan error, 1)
	go func() {
		errCh <- webSrv.Start()
	}()

	printStartupBanner(dnsSrv.Addr(), *httpAddr, st.DBPath(), blk.TotalBlockedDomains())

	select {
	case <-ctx.Done():
		log.Println("shutting down Void...")
	case err := <-errCh:
		if err != nil {
			log.Printf("web server error: %v", err)
		}
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = webSrv.Shutdown(shutdownCtx)
	_ = dnsSrv.Close()
	_ = col.Close()
	_ = st.Close()
}

func runAutoRefreshLoop(ctx context.Context, st *store.Store, webSrv *web.Server) {
	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			settings := st.GetSettings()
			interval := time.Duration(max(1, settings.RefreshIntervalHours)) * time.Hour
			lists := st.ListBlocklists()
			now := time.Now().UTC()
			needsRefresh := false
			for _, bl := range lists {
				if !bl.Enabled {
					continue
				}
				if bl.LastUpdated == nil || now.Sub(*bl.LastUpdated) >= interval {
					needsRefresh = true
					break
				}
			}
			if needsRefresh {
				refreshCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				webSrv.RefreshAllBlocklists(refreshCtx)
				cancel()
			}
		}
	}
}

func printStartupBanner(dnsAddr, httpAddr, dbPath string, blockedCount int) {
	webURL := formatDisplayURL(httpAddr)
	host, port, err := net.SplitHostPort(dnsAddr)
	if err != nil {
		host = "127.0.0.1"
		port = "5300"
	}
	if host == "" || host == "::" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}

	fmt.Printf("\nVoid DNS Network Blocker\n")
	fmt.Printf("  Web UI:          %s\n", webURL)
	fmt.Printf("  DNS Server:      %s (UDP + TCP)\n", dnsAddr)
	fmt.Printf("  Database:        %s\n", dbPath)
	fmt.Printf("  Active Domains:  %d\n", blockedCount)
	fmt.Printf("  Test Query:      dig @%s -p %s example.com\n\n", host, port)
}

func formatDisplayURL(httpAddr string) string {
	host, port, err := net.SplitHostPort(httpAddr)
	if err != nil {
		return "http://" + httpAddr
	}
	if host == "" || host == "::" || host == "0.0.0.0" {
		host = "localhost"
	}
	return fmt.Sprintf("http://%s:%s", host, port)
}
