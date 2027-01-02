package pluginhub

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"cyberstrike-ai/internal/pluginhub/catalog"
	"cyberstrike-ai/internal/pluginhub/manifest"
	"cyberstrike-ai/internal/pluginhub/source"

	"github.com/google/uuid"
)

// ErrUpdateUnavailable reports that the builtin entry already matches the
// latest upstream release.
var ErrUpdateUnavailable = errors.New("the builtin catalog entry is already on the latest upstream release")

// UpgradeCatalogPlan plans an in-place version bump for a builtin catalog
// entry. The embedded manifest is rewritten to the latest upstream release
// (metadata version plus image tags), validated, and planned exactly like a
// reviewed manifest. The returned plan follows the ordinary confirmation flow,
// so approval policies apply unchanged.
func (m *Manager) UpgradeCatalogPlan(ctx context.Context, request PlanRequest) (PlanResult, error) {
	if request.CatalogID == "" || request.Actor == "" {
		return PlanResult{}, ErrInvalidRequest
	}
	var entry catalog.Entry
	found := false
	for _, e := range catalog.Entries() {
		if e.ID == request.CatalogID {
			entry, found = e, true
			break
		}
	}
	if !found {
		return PlanResult{}, ErrInvalidRequest
	}
	raw, ok := catalog.Manifest(entry.ID)
	if !ok {
		return PlanResult{}, ErrCatalogManifest
	}
	current, err := manifest.DecodeDeclaration(raw)
	if err != nil {
		return PlanResult{}, ErrInvalidManifest
	}
	latest := m.cachedLatestRelease(ctx, entry)
	newVersion := strings.TrimPrefix(strings.TrimSpace(latest), "v")
	if newVersion == "" || !newerVersion(newVersion, current.Metadata.Version) {
		return PlanResult{}, ErrUpdateUnavailable
	}
	rewritten, err := rewriteManifestVersion(current.Canonical, current.Metadata.Version, newVersion)
	if err != nil {
		return PlanResult{}, ErrInvalidManifest
	}
	updated, err := manifest.DecodeDeclaration(rewritten)
	if err != nil {
		return PlanResult{}, ErrInvalidManifest
	}
	if updated.Metadata.Version != newVersion {
		return PlanResult{}, ErrInvalidManifest
	}
	repository, err := source.NormalizeGitHubRepository(updated.Metadata.Repository)
	if err != nil {
		return PlanResult{}, ErrSourceMismatch
	}
	payload, err := json.Marshal(source.Inspection{Repository: repository, Manifest: updated.Canonical})
	if err != nil {
		return PlanResult{}, err
	}
	inspectionID := uuid.NewString()
	now := time.Now().UTC()
	if err := m.db.SavePluginInspection(ctx, inspectionID, request.Actor, string(payload), now, now.Add(10*time.Minute)); err != nil {
		return PlanResult{}, err
	}
	return m.CreatePlan(ctx, PlanRequest{
		Actor: request.Actor, InspectionID: inspectionID, InstallID: request.InstallID,
		Manifest: updated.Canonical, Driver: "container", Isolation: request.Isolation,
	})
}

// rewriteManifestVersion rewrites the declared version plus every container
// image tag and staticEnv value that pins the previous version. Only exact
// ":<version>" tag suffixes are touched, so unrelated images (postgres:16-alpine)
// pass through unchanged.
func rewriteManifestVersion(canonical []byte, from, to string) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return nil, err
	}
	meta, _ := doc["metadata"].(map[string]any)
	if meta == nil {
		return nil, errors.New("manifest metadata missing")
	}
	meta["version"] = to
	distributions, _ := doc["distribution"].([]any)
	for _, rawDist := range distributions {
		dist, ok := rawDist.(map[string]any)
		if !ok {
			continue
		}
		services, _ := dist["services"].([]any)
		for _, rawService := range services {
			service, ok := rawService.(map[string]any)
			if !ok {
				continue
			}
			if image, ok := service["image"].(string); ok {
				service["image"] = strings.ReplaceAll(image, ":"+from, ":"+to)
			}
			if env, ok := service["staticEnv"].(map[string]any); ok {
				for name, value := range env {
					if text, ok := value.(string); ok && strings.Contains(text, ":"+from) {
						env[name] = strings.ReplaceAll(text, ":"+from, ":"+to)
					}
				}
			}
		}
	}
	return json.Marshal(doc)
}
