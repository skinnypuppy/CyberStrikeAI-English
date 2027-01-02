package pluginhub

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/pluginhub/source"

	"go.uber.org/zap"
)

type updateTransport func(*http.Request) (*http.Response, error)

func (u updateTransport) RoundTrip(r *http.Request) (*http.Response, error) { return u(r) }

func newUpdateTestManager(t *testing.T, tag string) *Manager {
	t.Helper()
	root := t.TempDir()
	db, err := database.NewDB(filepath.Join(root, "updates.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	m, err := New(db, config.PluginsConfig{}, root, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m.inspector = source.NewGitHubInspectorWithTransport(updateTransport(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/releases/latest") {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"tag_name":%q}`, tag))),
				Header: http.Header{}}, nil
		}
		return nil, fmt.Errorf("unexpected request: %s", r.URL)
	}), "")
	return m
}

func TestCatalogUpdateDetection(t *testing.T) {
	m := newUpdateTestManager(t, "v9.9.9")
	entries, _, err := m.ListCatalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.ID != "artex" {
			continue
		}
		found = true
		if e.LatestVersion != "v9.9.9" {
			t.Fatalf("latest version not surfaced: %+v", e)
		}
		if !e.UpdateAvailable {
			t.Fatalf("9.9.9 upstream vs 0.7.3 manifest must flag update: %+v", e)
		}
	}
	if !found {
		t.Fatal("artex entry missing from catalog")
	}
}

func TestCatalogNoFalseUpdateOnOlderTag(t *testing.T) {
	m := newUpdateTestManager(t, "v0.1.0")
	entries, _, err := m.ListCatalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.ID == "artex" && e.UpdateAvailable {
			t.Fatalf("older upstream tag must not flag update: %+v", e)
		}
	}
}

func TestNewerVersionComparison(t *testing.T) {
	if !newerVersion("v0.7.4", "0.7.3") {
		t.Fatal("patch bump should be newer")
	}
	if !newerVersion("0.10.0", "0.9.9") {
		t.Fatal("numeric comparison must not be lexical")
	}
	if !newerVersion("v1.0.0-rc1", "0.99.99") {
		t.Fatal("prerelease suffix should be ignored")
	}
	if newerVersion("v0.7.3", "0.7.3") {
		t.Fatal("equal versions are not updates")
	}
	if newerVersion("v0.7.2", "0.7.3") {
		t.Fatal("older tag is not an update")
	}
	if newerVersion("garbage", "0.7.3") || newerVersion("v0.7.4", "") {
		t.Fatal("incomparable versions must not flag updates")
	}
}
