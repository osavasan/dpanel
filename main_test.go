package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dpanel/internal/collector"
	_ "github.com/mattn/go-sqlite3"
)

func TestInitCollector(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "collector.sock")
	tokenFile := filepath.Join(tmpDir, "collector.token")

	_ = os.WriteFile(tokenFile, []byte("my-test-token\n"), 0600)

	t.Setenv("COLLECTOR_SOCK", sockPath)
	t.Setenv("COLLECTOR_TOKEN_FILE", tokenFile)
	t.Setenv("EXEC_TIMEOUT_SEC", "15")

	initCollector()

	if collectorClient == nil {
		t.Fatalf("expected collectorClient to be initialized")
	}
}

func TestRunners_WithCollector(t *testing.T) {
	tmpDir := t.TempDir()
	sockPath := filepath.Join(tmpDir, "col.sock")
	token := "runner-test-token"

	logger := log.New(io.Discard, "", 0)
	srv := collector.NewServer(collector.ServerConfig{
		SocketPath:     sockPath,
		SecretToken:    token,
		DefaultTimeout: 5 * time.Second,
		Logger:         logger,
	})

	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start collector server: %v", err)
	}
	defer srv.Stop()

	collectorClient = collector.NewClient(sockPath, token)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. runDF
	dfOut, err := runDF(ctx)
	if err != nil {
		t.Fatalf("runDF failed: %v", err)
	}
	if !strings.Contains(dfOut, "Filesystem") && !strings.Contains(dfOut, "/") {
		t.Errorf("unexpected runDF output: %s", dfOut)
	}

	// 2. runTop
	topOut, err := runTop(ctx)
	if err != nil {
		t.Fatalf("runTop failed: %v", err)
	}
	if !strings.Contains(topOut, "top -") && !strings.Contains(topOut, "Tasks:") && !strings.Contains(topOut, "PID") {
		t.Errorf("unexpected runTop output: %s", topOut)
	}

	// 3. runDockerStats (may fail if docker not running, but should return gracefully)
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = runDockerStats(shortCtx)
	shortCancel()

	// 4. runDockerInspect with valid ID
	shortCtx2, shortCancel2 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = runDockerInspect(shortCtx2, "nonexistent-container")
	shortCancel2()

	// 5. runDockerLogs
	shortCtx3, shortCancel3 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = runDockerLogs(shortCtx3, "nonexistent-container", 10)
	shortCancel3()

	// 6. runDockerStop
	shortCtx4, shortCancel4 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = runDockerStop(shortCtx4, "nonexistent-container")
	shortCancel4()

	// 7. runComposeServices & runComposePS with temp compose file
	composePath := filepath.Join(tmpDir, "docker-compose.yml")
	_ = os.WriteFile(composePath, []byte("version: '3'\nservices:\n  web:\n    image: nginx\n"), 0644)

	shortCtx5, shortCancel5 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = runComposeServices(shortCtx5, composePath)
	shortCancel5()

	shortCtx6, shortCancel6 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	_, _ = runComposePS(shortCtx6, composePath)
	shortCancel6()

	// 8. runAuthLog
	lines, _ := runAuthLog(ctx, 10)
	if lines == nil {
		t.Logf("runAuthLog returned nil or error as expected if /var/log/auth.log unreadable")
	}
}

func TestRunners_Fallback(t *testing.T) {
	// Point to non-existent socket to test fallback behavior
	collectorClient = collector.NewClient("/tmp/nonexistent-socket.sock", "bad-token")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// runDF should fall back to execCmdCombinedOutput
	dfOut, err := runDF(ctx)
	if err != nil {
		t.Fatalf("runDF fallback failed: %v", err)
	}
	if !strings.Contains(dfOut, "Filesystem") && !strings.Contains(dfOut, "/") {
		t.Errorf("unexpected fallback df output: %s", dfOut)
	}

	// runTop fallback
	topOut, err := runTop(ctx)
	if err != nil {
		t.Fatalf("runTop fallback failed: %v", err)
	}
	if !strings.Contains(topOut, "top -") && !strings.Contains(topOut, "Tasks:") && !strings.Contains(topOut, "PID") {
		t.Errorf("unexpected fallback top output: %s", topOut)
	}
}

func TestInitDB(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "test_init.db")
	var err error
	db, err = sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	defer db.Close()

	if err := initDB(); err != nil {
		t.Fatalf("initDB failed: %v", err)
	}

	// Check table exists
	var count int
	err = db.QueryRow("SELECT COUNT(1) FROM users").Scan(&count)
	if err != nil {
		t.Fatalf("users table does not exist: %v", err)
	}
}

func TestExtractComposeInfoFromInspect(t *testing.T) {
	t.Run("standard compose labels", func(t *testing.T) {
		raw := `[{"Config":{"Labels":{"com.docker.compose.project.config_files":"/var/www/compose.yaml","com.docker.compose.service":"polisapp"}}}]`
		path, svc, err := extractComposeInfoFromInspect([]byte(raw))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if path != "/var/www/compose.yaml" || svc != "polisapp" {
			t.Errorf("got path=%q svc=%q", path, svc)
		}
	})

	t.Run("multiple config files and dotted service name", func(t *testing.T) {
		raw := `[{"Config":{"Labels":{"com.docker.compose.project.config_files":"/var/www/compose.yaml,/var/www/override.yaml","com.docker.compose.service":"polisapp.adamshealthcare"}}}]`
		path, svc, err := extractComposeInfoFromInspect([]byte(raw))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if path != "/var/www/compose.yaml" || svc != "polisapp.adamshealthcare" {
			t.Errorf("got path=%q svc=%q", path, svc)
		}
	})

	t.Run("relative config file resolved with working_dir", func(t *testing.T) {
		raw := `[{"Config":{"Labels":{"com.docker.compose.project.config_files":"docker-compose.yml","com.docker.compose.project.working_dir":"/opt/app","com.docker.compose.service":"api"}}}]`
		path, svc, err := extractComposeInfoFromInspect([]byte(raw))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if path != "/opt/app/docker-compose.yml" || svc != "api" {
			t.Errorf("got path=%q svc=%q", path, svc)
		}
	})

	t.Run("missing compose labels", func(t *testing.T) {
		raw := `[{"Config":{"Labels":{"maintainer":"someone"}}}]`
		if _, _, err := extractComposeInfoFromInspect([]byte(raw)); err == nil {
			t.Errorf("expected error for non-compose container")
		}
	})

	t.Run("empty array and invalid json", func(t *testing.T) {
		if _, _, err := extractComposeInfoFromInspect([]byte(`[]`)); err == nil {
			t.Errorf("expected error for empty array")
		}
		if _, _, err := extractComposeInfoFromInspect([]byte(`not-json`)); err == nil {
			t.Errorf("expected error for invalid json")
		}
	})
}

func TestRunComposeRebuild(t *testing.T) {
	tmpDir := t.TempDir()
	fakeDocker := filepath.Join(tmpDir, "docker")
	script := "#!/bin/sh\necho \"REBUILD_CMD:$*\"\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0755); err != nil {
		t.Fatalf("failed to write fake docker: %v", err)
	}
	t.Setenv("PATH", tmpDir+":"+os.Getenv("PATH"))

	composeFile := filepath.Join(tmpDir, "compose.yaml")
	if err := os.WriteFile(composeFile, []byte("services:\n  app:\n    image: alpine\n"), 0644); err != nil {
		t.Fatalf("failed to write compose file: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. With collector
	sockPath := filepath.Join(tmpDir, "col.sock")
	token := "col-token"
	srv := collector.NewServer(collector.ServerConfig{
		SocketPath:     sockPath,
		SecretToken:    token,
		DefaultTimeout: 5 * time.Second,
		Logger:         log.New(io.Discard, "", 0),
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start collector: %v", err)
	}
	defer srv.Stop()

	collectorClient = collector.NewClient(sockPath, token)
	out, err := runComposeRebuild(ctx, composeFile, "app")
	if err != nil {
		t.Fatalf("runComposeRebuild via collector failed: %v", err)
	}
	expected := "REBUILD_CMD:compose -f " + composeFile + " up -d --build app"
	if strings.TrimSpace(out) != expected {
		t.Errorf("expected %q, got %q", expected, strings.TrimSpace(out))
	}

	// 2. Direct fallback when collector unavailable
	collectorClient = collector.NewClient(filepath.Join(tmpDir, "missing.sock"), "bad")
	outFallback, err := runComposeRebuild(ctx, composeFile, "app")
	if err != nil {
		t.Fatalf("runComposeRebuild fallback failed: %v", err)
	}
	if strings.TrimSpace(outFallback) != expected {
		t.Errorf("expected fallback %q, got %q", expected, strings.TrimSpace(outFallback))
	}
}

func TestRebuildContainerHandler(t *testing.T) {
	tmpDir := t.TempDir()
	composeFile := filepath.Join(tmpDir, "compose.yaml")
	if err := os.WriteFile(composeFile, []byte("services:\n  web:\n    image: nginx\n"), 0644); err != nil {
		t.Fatalf("failed to write compose file: %v", err)
	}

	fakeDocker := filepath.Join(tmpDir, "docker")
	script := `#!/bin/sh
if [ "$1" = "inspect" ]; then
  if [ "$2" = "compose123" ]; then
    echo '[{"Config":{"Labels":{"com.docker.compose.project.config_files":"` + composeFile + `","com.docker.compose.service":"web"}}}]'
    exit 0
  elif [ "$2" = "standalone123" ]; then
    echo '[{"Config":{"Labels":{}}}]'
    exit 0
  else
    echo "No such container" >&2
    exit 1
  fi
fi
if [ "$1" = "compose" ]; then
  echo "Rebuilt:$*"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0755); err != nil {
		t.Fatalf("failed to write fake docker: %v", err)
	}
	t.Setenv("PATH", tmpDir+":"+os.Getenv("PATH"))
	collectorClient = nil // test direct path cleanly

	// 1. Method not allowed
	reqGet := httptest.NewRequest(http.MethodGet, "/docker/rebuild", nil)
	recGet := httptest.NewRecorder()
	rebuildContainerHandler(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", recGet.Code)
	}

	// 2. Missing ID
	reqEmpty := httptest.NewRequest(http.MethodPost, "/docker/rebuild", strings.NewReader(`{}`))
	reqEmpty.Header.Set("Content-Type", "application/json")
	recEmpty := httptest.NewRecorder()
	rebuildContainerHandler(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for missing id, got %d", recEmpty.Code)
	}

	// 3. Invalid ID
	reqBadID := httptest.NewRequest(http.MethodPost, "/docker/rebuild", strings.NewReader(`{"id":"-bad;id"}`))
	reqBadID.Header.Set("Content-Type", "application/json")
	recBadID := httptest.NewRecorder()
	rebuildContainerHandler(recBadID, reqBadID)
	if recBadID.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid id, got %d", recBadID.Code)
	}

	// 4. Standalone container without compose labels
	reqStandalone := httptest.NewRequest(http.MethodPost, "/docker/rebuild", strings.NewReader(`{"id":"standalone123"}`))
	reqStandalone.Header.Set("Content-Type", "application/json")
	recStandalone := httptest.NewRecorder()
	rebuildContainerHandler(recStandalone, reqStandalone)
	if recStandalone.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for non-compose container, got %d: %s", recStandalone.Code, recStandalone.Body.String())
	}

	// 5. Valid compose container rebuild
	reqOK := httptest.NewRequest(http.MethodPost, "/docker/rebuild", strings.NewReader(`{"id":"compose123"}`))
	reqOK.Header.Set("Content-Type", "application/json")
	recOK := httptest.NewRecorder()
	rebuildContainerHandler(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", recOK.Code, recOK.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(recOK.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}
	if resp["ok"] != true || resp["service"] != "web" || resp["path"] != composeFile {
		t.Errorf("unexpected response payload: %+v", resp)
	}
	expectedOut := "Rebuilt:compose -f " + composeFile + " up -d --build web"
	if strings.TrimSpace(resp["output"].(string)) != expectedOut {
		t.Errorf("expected output %q, got %q", expectedOut, resp["output"])
	}
}
