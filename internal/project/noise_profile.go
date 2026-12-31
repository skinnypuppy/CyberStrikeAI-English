package project

import (
	"encoding/json"
	"fmt"
	"strings"
)

type noiseSpec struct {
	rps        int
	concurrent int
	nmapTiming string
	nmapRetry  int
	sqlDelay   string
	summary    string
}

var noiseSpecs = map[string]noiseSpec{
	"quiet": {
		rps: 2, concurrent: 1, nmapTiming: "-T2", nmapRetry: 2, sqlDelay: "0.5",
		summary: "Prefer existing evidence. Network requests run serially.",
	},
	"balanced": {
		rps: 5, concurrent: 2, nmapTiming: "-T3", nmapRetry: 2, sqlDelay: "0.2",
		summary: "Comply with the request rate and concurrency limits explicitly approved by the project.",
	},
	"aggressive": {
		rps: 20, concurrent: 5, nmapTiming: "-T4", nmapRetry: 1, sqlDelay: "0.05",
		summary: "Operate only within approved maintenance windows and comply with the approved rate and concurrency limits.",
	},
}

// ValidNoiseProfile reports whether profile is a supported setting (empty or off means disabled).
func ValidNoiseProfile(profile string) bool {
	if profile == "" || profile == "off" {
		return true
	}
	_, ok := noiseSpecs[profile]
	return ok
}

// NoiseLimits returns the per-host RPS and concurrency cap for a named profile.
func NoiseLimits(profile string) (rps int, concurrent int, ok bool) {
	spec, exists := noiseSpecs[strings.ToLower(strings.TrimSpace(profile))]
	if !exists {
		return 0, 0, false
	}
	return spec.rps, spec.concurrent, true
}

// ProjectNoiseProfile extracts a validated noise_profile from project scope_json.
func ProjectNoiseProfile(scopeJSON string) string {
	raw := strings.TrimSpace(scopeJSON)
	if raw == "" {
		return ""
	}
	var payload projectScopePayload
	if json.Unmarshal([]byte(raw), &payload) != nil {
		return ""
	}
	p := strings.ToLower(strings.TrimSpace(payload.NoiseProfile))
	if p == "" || p == "off" {
		return ""
	}
	if _, ok := noiseSpecs[p]; ok {
		return p
	}
	return ""
}

// BuildNoiseProfileBlock renders deterministic rate and concurrency flags for supported scanners.
// Empty or "off" returns an empty string so legacy prompts stay byte-identical.
func BuildNoiseProfileBlock(profile string) string {
	spec, ok := noiseSpecs[profile]
	if !ok {
		return ""
	}
	return fmt.Sprintf("\n[Noise Profile] %s\n%s\n"+
		"When calling scanning and probing tools, strictly pass parameters honoring these rate caps (%d RPS per host, max %d concurrent):\n"+
		"- nmap: %s --max-rate %d --max-retries %d\n"+
		"- nuclei: -rate-limit %d -c %d\n"+
		"- httpx: -rl %d -t %d\n"+
		"- katana: -rl %d -c %d\n"+
		"- ffuf: -rate %d -t %d\n"+
		"- dalfox: --rate-limit %d --workers %d\n"+
		"- sqlmap: --delay=%s --threads=1\n"+
		"Pause requests on HTTP 429 or 503, honor Retry-After, and stop and report on persistent anomalies.\n",
		profile, spec.summary, spec.rps, spec.concurrent,
		spec.nmapTiming, spec.rps, spec.nmapRetry,
		spec.rps, spec.concurrent,
		spec.rps, spec.concurrent,
		spec.rps, spec.concurrent,
		spec.rps, spec.concurrent,
		spec.rps, spec.concurrent,
		spec.sqlDelay,
	)
}

func buildNoiseProfileBlock(profile string) string {
	return BuildNoiseProfileBlock(profile)
}
