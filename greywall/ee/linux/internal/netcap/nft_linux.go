package netcap

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/childproc"
)

const nftTimeout = 10 * time.Second

// ApplyRuleset installs (or replaces) the table via `nft -f -`.
func ApplyRuleset(o RulesetOptions) error {
	return runNft(RenderRuleset(o))
}

// TeardownRuleset removes the table. Safe to call when it doesn't exist.
func TeardownRuleset() error {
	return runNft(RenderTeardown())
}

// RulesetPresent reports whether the table currently exists.
func RulesetPresent() bool {
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	_, err := childproc.Output(ctx, "nft", "list", "table", "inet", TableName)
	return err == nil
}

// NftAvailable checks that the nft binary exists and the kernel accepts a
// no-op transaction.
func NftAvailable() error {
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("nft binary not found (install nftables): %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	out, err := childproc.CombinedOutput(ctx, "nft", "list", "tables")
	if err != nil {
		return fmt.Errorf("nft list tables: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func runNft(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nftTimeout)
	defer cancel()
	res, err := childproc.Run(ctx, childproc.Cmd{Path: "nft", Args: []string{"-f", "-"}, Stdin: []byte(script), Combined: true})
	if err != nil {
		return fmt.Errorf("nft -f: %v: %s", err, strings.TrimSpace(string(res.Stdout)))
	}
	return nil
}
