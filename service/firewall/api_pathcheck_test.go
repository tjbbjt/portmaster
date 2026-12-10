package firewall

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheckTrustedPathPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission check is skipped on Windows")
	}

	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(root, "bin")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(sub, "app")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Safe permissions.
	if err := checkTrustedPathPermissions(exe, root+string(filepath.Separator)); err != nil {
		t.Fatalf("expected safe path, got: %s", err)
	}

	// Group/other-writable folder must be rejected.
	if err := os.Chmod(sub, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustedPathPermissions(exe, root+string(filepath.Separator)); err == nil {
		t.Fatal("expected error for world-writable folder")
	}
	if err := os.Chmod(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	// Group/other-writable file must be rejected.
	if err := os.Chmod(exe, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := checkTrustedPathPermissions(exe, root+string(filepath.Separator)); err == nil {
		t.Fatal("expected error for group-writable file")
	}

	// Path outside the root must be rejected.
	if err := checkTrustedPathPermissions("/usr/bin/env", root+string(filepath.Separator)); err == nil {
		t.Fatal("expected error for path outside root")
	}
}
