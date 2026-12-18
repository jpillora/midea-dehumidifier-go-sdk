package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/netip"
	"os"
	"os/signal"

	"github.com/jpillora/midea-dehumidifier-go-sdk/pkg/midea"
)

func main() {
	read := flag.Bool("read", false, "authenticate and read state using MIDEA_LAN_TOKEN and MIDEA_LAN_KEY")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: midea-dehumidifier [-read] IP_ADDRESS")
	}
	ip, err := netip.ParseAddr(flag.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	device, err := midea.Discover(ctx, ip)
	if err != nil {
		log.Fatal(err)
	}
	var result any = device
	if *read {
		client, err := midea.NewClient(device, os.Getenv("MIDEA_LAN_TOKEN"), os.Getenv("MIDEA_LAN_KEY"))
		if err != nil {
			log.Fatal(err)
		}
		if result, err = client.ReadState(ctx); err != nil {
			log.Fatal(err)
		}
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err := out.Encode(result); err != nil {
		log.Fatal(err)
	}
}
