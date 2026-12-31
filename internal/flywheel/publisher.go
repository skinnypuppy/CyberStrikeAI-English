package flywheel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/skillpackage"

	"go.uber.org/zap"
)

// PublishResult reports the published global artifact and revision handle.
type PublishResult struct {
	Candidate   *database.FlywheelCandidate `json:"candidate"`
	Revision    *database.FlywheelRevision  `json:"revision"`
	Indexed     bool                        `json:"indexed"`
	IndexNotice string                      `json:"index_notice,omitempty"`
}

// UpdateCandidateDraft allows a human reviewer to edit a draft candidate while re-enforcing deterministic redaction.
func (s *Service) UpdateCandidateDraft(candidateID, category, slug, title, summary, content string) (*database.FlywheelCandidate, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("flywheel service not initialized")
	}
	cur, err := s.db.GetFlywheelCandidate(candidateID)
	if err != nil {
		return nil, err
	}
	scope := LoadProjectRedactionScope(s.db, cur.SourceProjectID)
	sanContent, rep := SanitizeArtifact(firstNonEmpty(content, cur.SanitizedContent), scope)
	sanTitle, tRep := SanitizeArtifact(firstNonEmpty(title, cur.Title), scope)
	sanSummary, sRep := SanitizeArtifact(firstNonEmpty(summary, cur.Summary), scope)
	mergeRedactionReport(&rep, tRep)
	mergeRedactionReport(&rep, sRep)

	finalSlug := normalizeSkillSlug(firstNonEmpty(slug, cur.Slug), sanTitle, "playbook")
	if cur.TargetKind == database.FlywheelTargetSkill {
		sanContent = ensureValidSkillMarkdown(finalSlug, sanSummary, sanContent, nil, nil)
		sanContent, rep = SanitizeArtifact(sanContent, scope)
	}
	repJSON, _ := json.Marshal(rep)
	return s.db.UpdateFlywheelCandidateDraft(
		cur.ID,
		firstNonEmpty(category, cur.Category),
		finalSlug,
		sanTitle,
		sanSummary,
		sanContent,
		rep.Passed,
		string(repJSON),
		cur.TaxonomyJSON,
		cur.TechTagsJSON,
	)
}

// PublishCandidate promotes a redaction-verified candidate into the global Knowledge Base (with single-item incremental indexing)
// or into the Agent Skills directory (validated for Pi native progressive skill loading), saving a rollback snapshot first.
func (s *Service) PublishCandidate(ctx context.Context, candidateID, reviewerUserID, reviewNote string) (*PublishResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("flywheel service not initialized")
	}
	cand, err := s.db.GetFlywheelCandidate(candidateID)
	if err != nil {
		return nil, err
	}
	if cand.Status == database.FlywheelStatusPublished {
		rev, _ := s.db.GetFlywheelRevision(cand.PublishedRevisionID)
		return &PublishResult{Candidate: cand, Revision: rev}, nil
	}

	// Re-verify deterministic zero-leakage gate right before global write.
	scope := LoadProjectRedactionScope(s.db, cand.SourceProjectID)
	verifiedContent, rep := SanitizeArtifact(cand.SanitizedContent, scope)
	if !rep.Passed || !cand.RedactionPassed {
		return nil, fmt.Errorf("The sanitization gate failed (suspected source-project targets or credentials remain); clear sensitive fields in the draft before publishing")
	}

	switch cand.TargetKind {
	case database.FlywheelTargetKnowledge:
		return s.publishKnowledgeCandidate(ctx, cand, verifiedContent, reviewerUserID, reviewNote)
	case database.FlywheelTargetSkill:
		return s.publishSkillCandidate(cand, verifiedContent, reviewerUserID, reviewNote)
	default:
		return nil, fmt.Errorf("Candidate type does not support direct global publishing: %s", cand.TargetKind)
	}
}

func (s *Service) publishKnowledgeCandidate(ctx context.Context, cand *database.FlywheelCandidate, content, reviewerUserID, reviewNote string) (*PublishResult, error) {
	kbMgr, kbIdx := s.knowledgeBackend()
	if kbMgr == nil {
		return nil, fmt.Errorf("The knowledge base manager is not enabled; enable knowledge.enabled in the configuration first")
	}
	category := firstNonEmpty(cand.Category, "Flywheel Playbooks")
	title := strings.TrimSpace(cand.Title)
	if title == "" {
		return nil, fmt.Errorf("is empty")
	}

	var existing *knowledge.KnowledgeItem
	if strings.TrimSpace(cand.TargetID) != "" {
		existing, _ = kbMgr.GetItem(cand.TargetID)
	}
	if existing == nil {
		// Check if an item with the same (category, title) already exists to update cleanly rather than duplicating.
		if items, err := kbMgr.GetItems(category); err == nil {
			for _, it := range items {
				if it != nil && strings.EqualFold(strings.TrimSpace(it.Title), title) {
					existing = it
					break
				}
			}
		}
	}

	var item *knowledge.KnowledgeItem
	var err error
	revDraft := &database.FlywheelRevision{
		CandidateID:      cand.ID,
		TargetKind:       database.FlywheelTargetKnowledge,
		PublishedContent: content,
		PublishedSHA256:  sha256Hex(content),
		ActorUserID:      reviewerUserID,
	}

	if existing != nil {
		revDraft.ExistedBefore = true
		revDraft.PreviousTitle = existing.Title
		revDraft.PreviousCategory = existing.Category
		revDraft.PreviousContent = existing.Content
		revDraft.TargetPath = existing.FilePath
		item, err = kbMgr.UpdateItem(existing.ID, category, title, content)
	} else {
		item, err = kbMgr.CreateItem(category, title, content)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to write to the knowledge base: %w", err)
	}
	revDraft.TargetID = item.ID
	if revDraft.TargetPath == "" {
		revDraft.TargetPath = item.FilePath
	}

	rev, err := s.db.CreateFlywheelRevision(revDraft)
	if err != nil {
		return nil, err
	}
	if err := s.db.MarkFlywheelCandidatePublished(cand.ID, item.ID, rev.ID, reviewerUserID, reviewNote); err != nil {
		return nil, err
	}
	_, _ = s.db.RecordFlywheelItemFeedback("knowledge", item.ID, item.Title, "", "")

	indexed := false
	indexNotice := ""
	if kbIdx != nil {
		if idxErr := kbIdx.IndexItem(ctx, item.ID); idxErr != nil {
			indexNotice = "The knowledge file was ingested, but per-document incremental vector indexing has not finished yet (you can rebuild the knowledge base index later): " + idxErr.Error()
			s.logger.Warn("飞轮知识项单篇向量索引失败", zap.String("itemId", item.ID), zap.Error(idxErr))
		} else {
			indexed = true
		}
	} else {
		indexNotice = "the embedding indexer is not configured; the Markdown knowledge body was saved"
	}

	updatedCand, _ := s.db.GetFlywheelCandidate(cand.ID)
	return &PublishResult{
		Candidate:   updatedCand,
		Revision:    rev,
		Indexed:     indexed,
		IndexNotice: indexNotice,
	}, nil
}

func (s *Service) publishSkillCandidate(cand *database.FlywheelCandidate, content, reviewerUserID, reviewNote string) (*PublishResult, error) {
	if s.skillsRoot == nil || strings.TrimSpace(s.skillsRoot()) == "" {
		return nil, fmt.Errorf("is not configured")
	}
	root := s.skillsRoot()
	slug := normalizeSkillSlug(cand.Slug, cand.Title, "playbook")
	content = ensureValidSkillMarkdown(slug, cand.Summary, content, nil, nil)
	if err := skillpackage.ValidateSkillMDPackage([]byte(content), slug); err != nil {
		return nil, fmt.Errorf("SKILL.md schema validation failed: %w", err)
	}

	skillDir := skillpackage.SkillDir(root, slug)
	mdPath := filepath.Join(skillDir, "SKILL.md")

	revDraft := &database.FlywheelRevision{
		CandidateID:      cand.ID,
		TargetKind:       database.FlywheelTargetSkill,
		TargetID:         slug,
		TargetPath:       mdPath,
		PublishedContent: content,
		PublishedSHA256:  sha256Hex(content),
		ActorUserID:      reviewerUserID,
	}
	if prevBytes, readErr := os.ReadFile(mdPath); readErr == nil {
		revDraft.ExistedBefore = true
		revDraft.PreviousContent = string(prevBytes)
	}

	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		return nil, fmt.Errorf("failed to create the skill directory: %w", err)
	}
	if err := writeFileAtomic(mdPath, []byte(content), 0o644); err != nil {
		return nil, fmt.Errorf("failed to write SKILL.md: %w", err)
	}

	rev, err := s.db.CreateFlywheelRevision(revDraft)
	if err != nil {
		return nil, err
	}
	if err := s.db.MarkFlywheelCandidatePublished(cand.ID, slug, rev.ID, reviewerUserID, reviewNote); err != nil {
		return nil, err
	}
	_, _ = s.db.RecordFlywheelItemFeedback("skill", slug, cand.Title, "", "")

	updatedCand, _ := s.db.GetFlywheelCandidate(cand.ID)
	return &PublishResult{
		Candidate: updatedCand,
		Revision:  rev,
		Indexed:   true,
	}, nil
}

// RollbackRevision restores the pre-publish Knowledge item or SKILL.md (or deletes newly created files if none existed prior).
func (s *Service) RollbackRevision(ctx context.Context, revisionID string) (*database.FlywheelRevision, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("flywheel service not initialized")
	}
	rev, err := s.db.GetFlywheelRevision(revisionID)
	if err != nil {
		return nil, err
	}
	if rev.RolledBack {
		return rev, nil
	}

	switch rev.TargetKind {
	case database.FlywheelTargetKnowledge:
		kbMgr, kbIdx := s.knowledgeBackend()
		if kbMgr == nil {
			return nil, fmt.Errorf("not enabled")
		}
		if rev.ExistedBefore {
			if _, err := kbMgr.UpdateItem(rev.TargetID, rev.PreviousCategory, rev.PreviousTitle, rev.PreviousContent); err != nil {
				return nil, fmt.Errorf("failed to restore the previous knowledge entry: %w", err)
			}
			if kbIdx != nil {
				_ = kbIdx.IndexItem(ctx, rev.TargetID)
			}
		} else {
			if err := kbMgr.DeleteItem(rev.TargetID); err != nil && !strings.Contains(err.Error(), "does not exist") {
				return nil, fmt.Errorf("failed to roll back knowledge entry deletion: %w", err)
			}
		}
	case database.FlywheelTargetSkill:
		if s.skillsRoot == nil || strings.TrimSpace(s.skillsRoot()) == "" {
			return nil, fmt.Errorf("is not configured")
		}
		skillDir := skillpackage.SkillDir(s.skillsRoot(), rev.TargetID)
		mdPath := filepath.Join(skillDir, "SKILL.md")
		if rev.ExistedBefore {
			if err := os.MkdirAll(skillDir, 0o755); err != nil {
				return nil, err
			}
			if err := writeFileAtomic(mdPath, []byte(rev.PreviousContent), 0o644); err != nil {
				return nil, fmt.Errorf("failed to restore the previous SKILL.md version: %w", err)
			}
		} else {
			if err := os.RemoveAll(skillDir); err != nil {
				return nil, fmt.Errorf("failed to roll back removal of the new skill directory: %w", err)
			}
		}
	default:
		return nil, fmt.Errorf("rollback target type is not supported: %s", rev.TargetKind)
	}

	if err := s.db.MarkFlywheelRevisionRolledBack(rev.ID); err != nil {
		return nil, err
	}
	return s.db.GetFlywheelRevision(rev.ID)
}

func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".flywheel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
