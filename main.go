package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}
	var err error
	switch os.Args[1] {
	case "daemon", "serve":
		err = runDaemon(os.Args[2:])
	case "start":
		err = cliStart(os.Args[2:])
	case "stop":
		err = cliStop(os.Args[2:])
	case "status":
		err = cliStatus(os.Args[2:])
	case "expose":
		err = cliExpose(os.Args[2:])
	case "announce":
		err = cliAnnounce(os.Args[2:])
	case "delegate":
		err = cliDelegate(os.Args[2:])
	case "list":
		err = cliList()
	case "remove":
		err = cliRemove(os.Args[2:])
	case "socket-dir":
		err = cliSocketDir(os.Args[2:])
	case "router-socket":
		err = cliRouterSocket(os.Args[2:])
	case "system-register":
		err = cliSystemRegister(os.Args[2:])
	case "system-delegate":
		err = cliSystemDelegate(os.Args[2:])
	case "trust-guide":
		err = printGuide()
	case "trust":
		err = cliTrust(os.Args[2:])
	case "cert":
		err = cliCertificate(os.Args[2:])
	case "help", "--help", "-h":
		printUsage()
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
