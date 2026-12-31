package hytale

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreationOptionsRejectWrongType(t *testing.T) {
	a := &Adapter{}
	if _, err := a.Handle(context.Background(), "create.options", json.RawMessage(`{"typeId":"minecraft-java"}`)); err == nil || err.Error() != "invalid creation type" {
		t.Fatalf("expected invalid creation type error, got %v", err)
	}
}

func TestCreationHTMLAuthAndDraftLifecycle(t *testing.T) {
	for _, token := range []string{"naviserver:init", "naviserver:ready", "naviserver:draft", "create.options", "authBox", "authUrl", "authCode", "ticket!==generation", "naviserver:busy"} {
		if !strings.Contains(string(CreationHTML), token) {
			t.Fatalf("missing creation UI safeguard %q", token)
		}
	}
	for _, color := range []string{"#111", "#fff", "#000", "background:"} {
		if strings.Contains(strings.ToLower(string(CreationHTML)), color) {
			t.Fatalf("creation UI hardcodes base styling %q", color)
		}
	}

	runtimePath, err := exec.LookPath("node")
	if err != nil {
		runtimePath, err = exec.LookPath("bun")
		if err != nil {
			t.Skip("Node and Bun unavailable: embedded HTML behavior fixture not executed")
		}
	}
	htmlPath := filepath.Join(t.TempDir(), "create.html")
	if err := os.WriteFile(htmlPath, CreationHTML, 0644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(runtimePath, "create_test.cjs", htmlPath)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("embedded HTML behavior failed: %v\n%s", err, output)
	}

	accountPath := filepath.Join(t.TempDir(), "account.html")
	if err := os.WriteFile(accountPath, AccountHTML, 0644); err != nil {
		t.Fatal(err)
	}
	accCmd := exec.Command(runtimePath, "account_test.cjs", accountPath)
	if output, err := accCmd.CombinedOutput(); err != nil {
		t.Fatalf("embedded account HTML behavior failed: %v\n%s", err, output)
	}
}
