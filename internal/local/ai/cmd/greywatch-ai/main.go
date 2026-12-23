// Command greywatch-ai is the AI helper: an MCP server for
// outside agents, analysis runs for the desktop app, and the model list of
// a base URL. It runs as the user and reads data only through the local API.
//
//	greywatch-ai mcp      MCP over stdin/stdout
//	greywatch-ai run      one analysis run; request on stdin, NDJSON on stdout
//	greywatch-ai models   {"base_url","api_key"} on stdin → {"models":[...]}
//	greywatch-ai version
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/cli"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

const usage = `usage: greywatch-ai mcp | run | models | version
  mcp      MCP server on stdin/stdout (claude mcp add greywatch -- greywatch-ai mcp)
  run      one analysis run: a JSON request on stdin, NDJSON progress on stdout
  models   {"base_url","api_key"} on stdin: {"models":[...]} or {"error":"..."}
  version  print the version
The local API: GREYWATCH_API_SOCKET, else the platform default.
`

func main() {
	if len(os.Args) != 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(cli.ExitBadArgs)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	env := cli.Env{API: client.New(client.Socket()), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Version: version}
	code := cli.ExitOK
	switch os.Args[1] {
	case "mcp":
		if err := cli.MCP(ctx, env.API, &mcp.StdioTransport{}, version); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "greywatch-ai mcp:", err)
			code = cli.ExitFailed
		}
	case "run":
		code = cli.Run(ctx, env)
	case "models":
		code = cli.Models(ctx, env)
	case "version", "--version", "-version":
		fmt.Println("greywatch-ai", version)
	default:
		fmt.Fprint(os.Stderr, usage)
		code = cli.ExitBadArgs
	}
	stop()
	os.Exit(code)
}
