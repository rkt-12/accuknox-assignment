// Command proc-filter lets one process (by name) use only one TCP port:
// it can connect to and listen on that port and nothing else. Other
// processes are not affected. Runs until stopped with Ctrl+C.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rkt-12/accuknox-assignment/procfilter"
)

func main() {
	proc := flag.String("proc", "myprocess", "process name to restrict (as in /proc/<pid>/comm)")
	port := flag.Uint("port", 4040, "the only TCP port the process may use")
	cgroup := flag.String("cgroup", procfilter.CgroupRoot(), "cgroup v2 path to attach to")
	flag.Parse()
	if *proc == "" {
		log.Fatal("-proc must not be empty")
	}
	if *port == 0 || *port > 65535 {
		log.Fatalf("invalid port %d", *port)
	}
	if len(*proc) > 15 {
		log.Printf("warning: the kernel keeps only 15 characters of a process name; matching %q", (*proc)[:15])
	}

	f, err := procfilter.Attach(*cgroup, *proc, uint16(*port))
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	log.Printf("%q may only use TCP port %d (cgroup %s, Ctrl+C to stop)", *proc, *port, *cgroup)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Print("detached")
}
