//go:build linux

package fsmon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf/link"
)

// pinParent holds the policy enforcement a build pinned. Every build can
// remove it, also a build that has no policy enforcement.
const pinParent = "/sys/fs/bpf/greywatch-fs"

// discardPins detaches a previous incarnation's programs and drops its maps.
func discardPins(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "links-") {
			if err := detachLinks(path); err != nil {
				return err
			}
			continue
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func detachLinks(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		l, err := link.LoadPinnedLink(path, nil)
		if err != nil {
			if rerr := os.Remove(path); rerr != nil {
				return err
			}
			continue
		}
		_ = l.Unpin()
		_ = l.Close()
	}
	return os.Remove(dir)
}

// RemovePinnedEnforcement removes enforcement left by any build, including one
// whose daemon is no longer running. Package removal calls it.
func RemovePinnedEnforcement() error {
	if err := discardBuilds(""); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(pinParent); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func discardBuilds(keep string) error {
	builds, err := os.ReadDir(pinParent)
	if err != nil {
		return err
	}
	for _, entry := range builds {
		path := filepath.Join(pinParent, entry.Name())
		if path == keep {
			continue
		}
		if err := discardPins(path); err != nil {
			return err
		}
		_ = os.Remove(path)
	}
	return nil
}
