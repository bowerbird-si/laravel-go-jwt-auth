package laraveljwt

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestRegularFileInputs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := openRegular(path); err == nil {
		f.Close()
		t.Fatal("expected a regular file")
	}
	if _, err := readPEM(path, ""); err == nil {
		t.Fatal("expected PEM error")
	}
	if _, _, err := readEnvFile(path); err == nil {
		t.Fatal("expected dotenv error")
	}
}
