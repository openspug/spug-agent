package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/openspug/spug-agent/agent"
)

// Version is set by release builds with -ldflags "-X main.Version=vX.Y.Z".
var Version = "dev"

func main() {
	agent.BuildVersion = Version
	if len(os.Args) == 2 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println(Version)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := agent.Run(ctx, os.Args[1:]); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "spug-agent: %v\n", err)
		os.Exit(1)
	}
}
