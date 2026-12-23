// Command tsgen writes the desktop app's API types (app/src/api/types.ts).
package main

import (
	"fmt"
	"os"

	"github.com/GreyhavenHQ/greywatch/internal/local/api"
)

func main() {
	out := "app/src/api/types.ts"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	if err := os.WriteFile(out, []byte(api.TypeScript()), 0o644); err != nil { //nolint:gosec // a source file
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
