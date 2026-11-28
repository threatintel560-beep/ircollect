// Command ircollect is an agentless incident response collector.
package main

import (
	"os"

	"ircollect/internal/cli"
)

func main() { os.Exit(cli.Run(os.Args[1:])) }
