package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/CRACKRAMMER/Citadel/internal/auth"
	"github.com/CRACKRAMMER/Citadel/internal/bootstrap"
	"github.com/CRACKRAMMER/Citadel/internal/config"
	"github.com/CRACKRAMMER/Citadel/internal/mailer"
	"github.com/CRACKRAMMER/Citadel/internal/seed"
	"github.com/CRACKRAMMER/Citadel/internal/server"
	"github.com/CRACKRAMMER/Citadel/internal/store"
	"github.com/CRACKRAMMER/Citadel/internal/turnstile"
	"github.com/CRACKRAMMER/Citadel/web"
)

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}

	var err error
	switch cmd {
	case "serve":
		err = runServe(args)
	case "migrate":
		err = runMigrate(args)
	case "init-admin":
		err = runInitAdmin(args)
	default:
		err = fmt.Errorf("unknown subcommand %q (expected: serve, migrate, init-admin)", cmd)
	}
	if err != nil {
		log.Fatalf("citadeld %s failed: %v", cmd, err)
	}
}

func runMigrate(_ []string) error {
	cfg, err := config.Load(false)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pgStore, pool, err := store.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := pgStore.Migrate(ctx); err != nil {
		return err
	}
	log.Println("citadeld migrate: schema citadel is up to date")
	return nil
}

func runInitAdmin(args []string) error {
	fsFlags := flag.NewFlagSet("init-admin", flag.ContinueOnError)
	email := fsFlags.String("email", os.Getenv("CITADEL_ADMIN_EMAIL"), "Super admin email address")
	name := fsFlags.String("name", os.Getenv("CITADEL_ADMIN_NAME"), "Display name for the super admin")
	password := fsFlags.String("password", "", "Custom password (min 8 chars; omit to generate a random password)")
	passwordStdin := fsFlags.Bool("password-stdin", false, "Read password from stdin instead of command-line flag")
	forceReset := fsFlags.Bool("force-reset", false, "Allow promoting an existing user and resetting their password")
	if err := fsFlags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	pwd := *password
	if *passwordStdin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return fmt.Errorf("read password from stdin: %w", err)
		}
		pwd = strings.TrimRight(string(raw), "\r\n")
	} else if pwd == "" {
		pwd = os.Getenv("CITADEL_ADMIN_PASSWORD")
	}

	cfg, err := config.Load(false)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" && strings.TrimSpace(cfg.InitAdminName) != "" {
		*name = cfg.InitAdminName
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pgStore, pool, err := store.OpenPostgres(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := pgStore.Migrate(ctx); err != nil {
		return err
	}
	if _, err := seed.EnsureDefaultAppsAndSuperAdminGrants(ctx, pgStore, cfg.ManifestsDir); err != nil {
		return fmt.Errorf("seed default apps: %w", err)
	}

	res, err := bootstrap.InitSuperAdmin(ctx, pgStore, bootstrap.InitSuperAdminOptions{
		Email:      *email,
		Name:       *name,
		Password:   pwd,
		ForceReset: *forceReset,
	})
	if err != nil {
		return err
	}

	fmt.Printf("citadeld init-admin complete: user_id=%s email=%s name=%q global_role=%s created=%v password_updated=%v\n",
		res.User.ID.String(), res.User.Email, res.User.Name, res.User.GlobalRole, res.Created, res.PasswordUpdated)
	if res.GeneratedPassword != "" {
		fmt.Printf("Generated password (save immediately; not shown again): %s\n", res.GeneratedPassword)
	}
	return nil
}

func runServe(_ []string) error {
	cfg, err := config.Load(true)
	if err != nil {
		return err
	}

	initCtx, cancelInit := context.WithTimeout(context.Background(), 30*time.Second)
	pgStore, pool, err := store.OpenPostgres(initCtx, cfg.DatabaseURL)
	cancelInit()
	if err != nil {
		return err
	}
	defer pool.Close()

	migCtx, cancelMig := context.WithTimeout(context.Background(), 30*time.Second)
	if err := pgStore.Migrate(migCtx); err != nil {
		cancelMig()
		return err
	}
	if _, err := seed.EnsureDefaultAppsAndSuperAdminGrants(migCtx, pgStore, cfg.ManifestsDir); err != nil {
		cancelMig()
		return fmt.Errorf("seed default apps: %w", err)
	}
	if strings.TrimSpace(cfg.InitAdminEmail) != "" {
		superCount, err := pgStore.CountSuperAdmins(migCtx)
		if err != nil {
			cancelMig()
			return fmt.Errorf("count super_admins: %w", err)
		}
		if superCount == 0 {
			if strings.TrimSpace(cfg.InitAdminPassword) == "" {
				cancelMig()
				return fmt.Errorf("auto-bootstrap requires CITADEL_ADMIN_PASSWORD (or run `citadeld init-admin` interactively); refusing to log a generated password during serve")
			}
			res, err := bootstrap.InitSuperAdmin(migCtx, pgStore, bootstrap.InitSuperAdminOptions{
				Email:      cfg.InitAdminEmail,
				Name:       cfg.InitAdminName,
				Password:   cfg.InitAdminPassword,
				ForceReset: false,
			})
			if err != nil {
				cancelMig()
				return fmt.Errorf("auto-bootstrap super_admin: %w", err)
			}
			log.Printf("citadeld auto-bootstrapped initial super_admin %s using configured CITADEL_ADMIN_PASSWORD", res.User.Email)
		}
	}
	cancelMig()

	addrs, err := cfg.ResolveListenAddrs()
	if err != nil {
		return err
	}

	mailClient, err := mailer.NewFromConfig(cfg)
	if err != nil {
		return fmt.Errorf("configure mailer: %w", err)
	}
	turnstileVerifier := turnstile.NewFromConfig(cfg)

	var distFS fs.FS = web.DistFS
	authSvc := auth.NewService(cfg, pgStore)
	srvHandler := server.New(cfg, pgStore, authSvc, distFS,
		server.WithMailer(mailClient),
		server.WithTurnstile(turnstileVerifier),
	).Handler()

	listeners := make([]net.Listener, 0, len(addrs))
	for _, addr := range addrs {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, openLn := range listeners {
				_ = openLn.Close()
			}
			return fmt.Errorf("listen on %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
		log.Printf("citadeld listening on http://%s", ln.Addr().String())
	}

	httpServer := &http.Server{
		Handler:           srvHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, len(listeners))
	var wg sync.WaitGroup
	for _, ln := range listeners {
		wg.Add(1)
		go func(listener net.Listener) {
			defer wg.Done()
			if err := httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("serve %s: %w", listener.Addr().String(), err)
			}
		}(ln)
	}

	bgCtx, cancelBg := context.WithCancel(context.Background())
	defer cancelBg()
	go func() {
		runOnce := func() {
			cleanCtx, cancelClean := context.WithTimeout(bgCtx, 15*time.Second)
			defer cancelClean()
			if err := pgStore.CleanupExpired(cleanCtx, time.Now().UTC()); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("citadeld cleanup warning: %v", err)
			}
		}
		timer := time.NewTimer(1 * time.Minute)
		defer timer.Stop()
		select {
		case <-bgCtx.Done():
			return
		case <-timer.C:
			runOnce()
		}
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-ticker.C:
				runOnce()
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("citadeld received signal %s, shutting down gracefully", sig)
	case serveErr := <-errCh:
		cancelBg()
		return serveErr
	}
	cancelBg()

	shutCtx, cancelShut := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShut()
	if err := httpServer.Shutdown(shutCtx); err != nil {
		return err
	}
	wg.Wait()
	return nil
}
