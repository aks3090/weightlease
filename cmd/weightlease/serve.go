package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/server"
)

func serviceContext() (context.Context, context.CancelFunc) {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

func initDeployment(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "deployment", "new directory to create")
	broker := fs.String("broker-url", "http://127.0.0.1:8081", "broker address as seen by the custodian")
	ttl := fs.Duration("ttl", 5*time.Minute, "lease length")
	vault := fs.String("vault-addr", "", "wrap the customer share with this Vault's Transit engine")
	token := fs.String("vault-token-file", "", "file holding the Vault token")
	transit := fs.String("vault-transit-key", "weightlease", "Transit key name")
	fs.Parse(args)

	o := server.InitOptions{Dir: *dir, BrokerURL: *broker, TTL: *ttl}
	if *vault != "" {
		o.Vault = &server.VaultConfig{Addr: *vault, TokenFile: *token, TransitKey: *transit}
	}
	ctx, stop := serviceContext()
	defer stop()
	return server.Init(ctx, o)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "", "service config file")
	listen := fs.String("listen", "", "override the listen address")
	ledger := fs.String("ledger", "", "override the ledger path")
	fs.Parse(args)
	c, err := server.LoadConfig(*path)
	if err != nil {
		return err
	}
	if *listen != "" {
		c.Listen = *listen
	}
	if *ledger != "" {
		c.Ledger = *ledger
	}
	ctx, stop := serviceContext()
	defer stop()
	return server.Run(ctx, c)
}

func publish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	to := fs.String("to", "", "comma-separated service URLs, custodian first")
	fs.Parse(args)
	if *to == "" || fs.NArg() == 0 {
		return errors.New("publish needs -to and at least one statement file")
	}
	ctx, stop := serviceContext()
	defer stop()
	for _, f := range fs.Args() {
		st, err := server.ReadStatement(f)
		if err != nil {
			return err
		}
		if err := server.Send(ctx, st, strings.Split(*to, ",")...); err != nil {
			return err
		}
	}
	return nil
}

func revoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	to := fs.String("to", "", "comma-separated service URLs, custodian first")
	key := fs.String("key", "", "owner or platform signing key file")
	kind := fs.String("kind", "", "chip, gpu, measurement or model")
	value := fs.String("value", "", "identifier to revoke")
	reason := fs.String("reason", "", "recorded in both logs")
	fs.Parse(args)
	if *to == "" {
		return errors.New("-to is required")
	}
	ctx, stop := serviceContext()
	defer stop()
	st, err := server.Revoke(*key, policy.Revocation{Kind: *kind, Value: *value, Reason: *reason})
	if err != nil {
		return err
	}
	return server.Send(ctx, st, strings.Split(*to, ",")...)
}

func guest(args []string) error {
	fs := flag.NewFlagSet("guest", flag.ExitOnError)
	dir := fs.String("dir", "deployment/guest", "guest directory written by init")
	broker := fs.String("broker", "http://127.0.0.1:8081", "broker URL")
	custodian := fs.String("custodian", "http://127.0.0.1:8082", "custodian URL")
	hold := fs.Bool("hold", false, "keep renewing until the lease is lost")
	wait := fs.Duration("wait", 30*time.Second, "how long to retry services that cannot be reached")
	fs.Parse(args)
	ctx, stop := serviceContext()
	defer stop()
	return server.Guest(ctx, server.GuestOptions{Dir: *dir, Broker: *broker, Custodian: *custodian, Hold: *hold, Wait: *wait})
}
