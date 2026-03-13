package main

import (
	"context"
	"log"
	"os/signal"
	"syscall"

	"gandon/internal/altscanner"
	"gandon/internal/blacklist"
	"gandon/internal/config"
	"gandon/internal/discord"
	"gandon/internal/doh"
	"gandon/internal/dpi"
	"gandon/internal/proxy"
)

func main() {
	cfg := config.Default()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	bl := blacklist.New(cfg.SeedDomains)
	go bl.StartAutoRefresh(ctx, cfg.BlacklistRefresh)

	dohClient := doh.New(cfg.DoHProvider, cfg.DoHTimeout)
	dpiHandler := dpi.New(cfg.RequestSplitPoints, cfg.HostCaseAlternation)
	scanner := altscanner.New(cfg.ScanTimeout)

	voice := discord.NewVoiceRelay(cfg.DiscordVoiceEndpoint)
	voiceStop := make(chan struct{})
	go func() {
		if err := voice.KeepAlive(voiceStop); err != nil {
			log.Printf("voice keepalive exited: %v", err)
		}
	}()

	srv := proxy.New(cfg.ListenAddr, bl, dpiHandler, dohClient, scanner)
	go func() {
		<-ctx.Done()
		close(voiceStop)
		_ = srv.Shutdown(context.Background())
	}()

	if err := srv.ListenAndServe(); err != nil {
		log.Printf("proxy stopped: %v", err)
	}
}
