// Command greywatchctl is the operator CLI for greywatchd — the Linux
// counterpart of the macOS menu-bar dashboard.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/config"
	"github.com/GreyhavenHQ/greywatch/greywall/ee/linux/internal/ctl"
	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/logx"
)

var (
	socket  string
	asJSON  bool
	version = "dev"
)

// Optional build parts register here in init(). A command hook runs when
// every command below is on root. A status hook runs at the end of the
// human status rendering, with the daemon's raw status JSON.
var (
	commandHooks []func(root *cobra.Command)
	statusHooks  []func(raw []byte, line func(k, v string), section func(title string))
)

func main() {
	root := &cobra.Command{Use: "greywatchctl", Short: "Control and inspect the Greywatch EE endpoint daemon", SilenceUsage: true}
	root.PersistentFlags().StringVar(&socket, "socket", config.DefaultSocket, "greywatchd control socket")
	root.Version = version

	status := &cobra.Command{Use: "status", Short: "Show endpoint health (proxy, interception, filesystem)", RunE: runStatus}
	status.Flags().BoolVar(&asJSON, "json", false, "raw JSON")
	root.AddCommand(status)
	ca := &cobra.Command{Use: "ca", Short: "MITM CA trust"}
	ca.AddCommand(&cobra.Command{Use: "install", Short: "Install the MITM CA as a trusted root", RunE: func(*cobra.Command, []string) error {
		out, err := client().Post("/v1/ca/install", nil)
		printJSON(out)
		return err
	}})
	ca.AddCommand(&cobra.Command{Use: "status", Short: "Report where the MITM CA is trusted", RunE: func(*cobra.Command, []string) error {
		out, err := client().Get("/v1/ca/status")
		printJSON(out)
		return err
	}})
	ca.AddCommand(&cobra.Command{Use: "remove", Short: "Remove the MITM CA from all trust stores", RunE: func(*cobra.Command, []string) error {
		_, err := client().Post("/v1/ca/remove", nil)
		return err
	}})
	root.AddCommand(ca)

	fs := &cobra.Command{Use: "fs", Short: "Filesystem monitor"}
	fs.AddCommand(&cobra.Command{Use: "stats", Short: "Capture counters (seen / untracked / filtered / coalesced / emitted)", RunE: func(*cobra.Command, []string) error {
		out, err := client().Get("/v1/fs/stats")
		printJSON(out)
		return err
	}})
	root.AddCommand(fs)

	var follow bool
	var category string
	logs := &cobra.Command{Use: "logs", Short: "Show greywatchd logs (journalctl)", RunE: func(*cobra.Command, []string) error {
		args := []string{"-u", "greywatchd", "--no-pager", "-o", "cat"}
		if follow {
			args = append(args, "-f")
		} else {
			args = append(args, "-n", "200")
		}
		if category != "" {
			args = append(args, "-g", "\\[greywatch:"+category+"\\]")
		}
		cmd := exec.Command("journalctl", args...) //nolint:gosec // fixed tool, validated args
		cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
		return cmd.Run()
	}}
	logs.Flags().BoolVarP(&follow, "follow", "f", false, "follow")
	logs.Flags().StringVar(&category, "category", "", "only one category (core, profile, flow, fs, net, http, ca)")
	root.AddCommand(logs)

	var purge bool
	uninstall := &cobra.Command{Use: "uninstall", Short: "Stop the daemon, remove the ruleset and CA trust (and state with --purge)", RunE: func(*cobra.Command, []string) error {
		if os.Geteuid() != 0 {
			return fmt.Errorf("run as root")
		}
		if out, err := exec.Command("systemctl", "disable", "--now", "greywatchd").CombinedOutput(); err != nil {
			return fmt.Errorf("stop greywatchd: %w: %s", err, logx.SafeText(string(out)))
		}
		if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
			_ = conn.Close()
			return fmt.Errorf("daemon still reachable; refusing to remove active trust")
		}
		if out, err := exec.Command("greywatchd", "--uninstall").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "%s", out)
			return err
		}
		if purge {
			if err := os.RemoveAll(config.DefaultStateDir); err != nil {
				return err
			}
			fmt.Println("removed", config.DefaultStateDir)
		}
		fmt.Println("greywatchd stopped, ruleset and CA trust removed; remove the package with your package manager")
		return nil
	}}
	uninstall.Flags().BoolVar(&purge, "purge", false, "also delete /var/lib/greywatch (all recorded data and settings)")
	root.AddCommand(uninstall)

	for _, hook := range commandHooks {
		hook(root)
	}
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func client() ctl.Client { return ctl.Client{Socket: socket} }

func printJSON(b []byte) {
	if len(b) == 0 {
		return
	}
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		fmt.Println(buf.String())
		return
	}
	fmt.Println(string(b))
}

// statusDoc mirrors the daemon's status map for the human rendering.
type statusDoc struct {
	Version string `json:"version"`
	Proxy   struct {
		Phase        string `json:"phase"`
		Reason       string `json:"reason"`
		Attribution  string `json:"attribution"`
		ProxyPort    int    `json:"proxy_port"`
		OpenFlows    int    `json:"open_flows"`
		Accepted     uint64 `json:"accepted"`
		Attributed   uint64 `json:"attributed"`
		Unattributed uint64 `json:"unattributed"`
		MITMRunning  bool   `json:"mitm_running"`
	} `json:"proxy"`
	FS struct {
		State    string `json:"state"`
		Reason   string `json:"reason"`
		Tracked  int    `json:"tracked_pids"`
		Seen     uint64 `json:"seen"`
		Emitted  uint64 `json:"emitted"`
		Filtered uint64 `json:"filtered"`
	} `json:"fs"`
	CA struct {
		Installed bool     `json:"installed"`
		Distro    string   `json:"distro"`
		NSS       []string `json:"nss_databases"`
		Firefox   bool     `json:"firefox_policy"`
		Env       bool     `json:"env"`
		Error     string   `json:"error"`
	} `json:"ca"`
}

func runStatus(*cobra.Command, []string) error {
	out, err := client().Get("/v1/status")
	if err != nil {
		return err
	}
	if asJSON {
		printJSON(out)
		return nil
	}
	var d statusDoc
	if err := json.Unmarshal(out, &d); err != nil {
		printJSON(out)
		return nil
	}
	var w strings.Builder
	defer func() { fmt.Print(w.String()) }()
	fmt.Fprintf(&w, "Greywatch EE %s\n\n", logx.SafeText(d.Version))
	line := func(k, v string) { fmt.Fprintf(&w, "  %-22s %s\n", k, logx.SafeText(v)) }

	w.WriteString("Proxy\n")
	p := d.Proxy.Phase
	if d.Proxy.Reason != "" {
		p += " (" + d.Proxy.Reason + ")"
	}
	line("state", p)
	line("attribution", d.Proxy.Attribution)
	line("flows", fmt.Sprintf("%d open, %d accepted, %d attributed, %d unattributed", d.Proxy.OpenFlows, d.Proxy.Accepted, d.Proxy.Attributed, d.Proxy.Unattributed))
	switch {
	case d.CA.Installed && d.Proxy.MITMRunning:
		line("HTTPS inspection", "active (full request URLs logged for the apps that a profile captures)")
	case d.CA.Installed:
		line("HTTPS inspection", "certificate trusted, interception not running")
	default:
		line("HTTPS inspection", "certificate not trusted — run `greywatchctl ca install`"+errSuffix(d.CA.Error))
	}
	w.WriteString("\nFilesystem monitoring\n")
	f := d.FS.State
	if d.FS.Reason != "" {
		f += " (" + d.FS.Reason + ")"
	}
	line("state", f)
	line("events", fmt.Sprintf("%d tracked pids, %d seen, %d emitted, %d filtered", d.FS.Tracked, d.FS.Seen, d.FS.Emitted, d.FS.Filtered))

	section := func(title string) { w.WriteString("\n" + title + "\n") }
	for _, hook := range statusHooks {
		hook(out, line, section)
	}
	return nil
}

func errSuffix(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return ": " + s
}
