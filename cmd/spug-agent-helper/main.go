package main

import (
	"flag"
	"log"

	"github.com/openspug/spug-agent/agent/helper"
)

func main() {
	socket := flag.String("socket", helper.DefaultSocket, "local Unix socket (or systemd-activated listener)")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		return
	}
	if err := helper.Serve(*socket); err != nil {
		log.Fatal(err)
	}
}
