package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// checkTrustedPathPermissions checks that the given executable, and every
// folder from the trusted root down to it, cannot be written to by group or
// other users. Portmaster grants full API access to programs inside its
// install folder, so a folder that ordinary users can write to would let any
// local program gain that access.
//
// The check is skipped on Windows, where Go does not report ACL-based
// permissions in file modes.
func checkTrustedPathPermissions(execPath, trustedRoot string) error {
	if runtime.GOOS == "windows" {
		return nil
	}

	root := filepath.Clean(trustedRoot)
	current := filepath.Clean(execPath)
	if current != root && !strings.HasPrefix(current, root+string(filepath.Separator)) {
		return fmt.Errorf("%s is not inside %s", current, root)
	}

	for {
		info, err := os.Stat(current)
		if err != nil {
			return fmt.Errorf("failed to check %s: %w", current, err)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is writable by non-owner users (mode %s)", current, info.Mode().Perm())
		}

		if current == root {
			return nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			// Reached the file system root without passing the trusted root.
			return fmt.Errorf("%s is not inside %s", execPath, root)
		}
		current = parent
	}
}
