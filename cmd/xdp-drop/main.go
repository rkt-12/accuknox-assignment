// Command xdp-drop drops incoming TCP packets to one port on an interface
// until it is stopped with Ctrl+C.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rkt-12/accuknox-assignment/xdpdrop"
)

func main() {
	iface := flag.String("iface", "lo", "network interface to attach to")
	port := flag.Uint("port", 4040, "TCP destination port to drop")
	flag.Parse()
	if *port == 0 || *port > 65535 {
		log.Fatalf("invalid port %d", *port)
	}

	d, err := xdpdrop.Attach(*iface, uint16(*port))
	if err != nil {
		log.Fatal(err)
	}
	defer d.Close()
	log.Printf("dropping TCP packets to port %d on %s (Ctrl+C to stop)", *port, *iface)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Print("detached")
}
