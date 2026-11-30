package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"cubus.sh/artifact/internal/artifact"
)

func (m *MemoryStore) ListCommentThreads(_ context.Context, artifactID string, filter ListCommentThreadsFilter) ([]CommentThread, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]CommentThread, 0)
	for _, th := range m.commentThreads {
		if th.ArtifactID != artifactID {
			continue
		}
		if filter.Version > 0 && th.ArtifactVersion != filter.Version {
			continue
		}
		if (filter.Status == ThreadStatusOpen || filter.Status == ThreadStatusResolved) && th.Status != filter.Status {
			continue
		}
		out = append(out, m.hydrateThreadLocked(th))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (m *MemoryStore) GetCommentThread(_ context.Context, artifactID, threadID string) (CommentThread, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	th, ok := m.commentThreads[threadID]
	if !ok || th.ArtifactID != artifactID {
		return CommentThread{}, ErrNotFound
	}
	return m.hydrateThreadLocked(th), nil
}

func (m *MemoryStore) hydrateThreadLocked(th CommentThread) CommentThread {
	if u, ok := m.users[th.CreatedBy]; ok {
		th.CreatedByName = u.Username
	}
	if th.ResolvedBy != nil {
		if u, ok := m.users[*th.ResolvedBy]; ok {
			name := u.Username
			th.ResolvedByName = &name
		}
	}
	comments := make([]Comment, 0)
	for _, c := range m.comments {
		if c.ThreadID == th.ID {
			if u, ok := m.users[c.AuthorID]; ok {
				c.AuthorUsername = u.Username
			}
			comments = append(comments, c)
		}
	}
	sort.Slice(comments, func(i, j int) bool {
		if comments[i].CreatedAt.Equal(comments[j].CreatedAt) {
			return comments[i].ID < comments[j].ID
		}
		return comments[i].CreatedAt.Before(comments[j].CreatedAt)
	})
	th.Comments = comments
	return th
}

func (m *MemoryStore) CreateCommentThread(_ context.Context, artifactID string, artifactVersion int, authorID, anchorType string, anchor CommentAnchor, body string) (CommentThread, error) {
	cleanBody, err := SanitizeCommentBody(body)
	if err != nil {
		return CommentThread{}, err
	}
	normType, normAnchor, err := NormalizeAnchor(anchorType, anchor)
	if err != nil {
		return CommentThread{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	art, ok := m.artifacts[artifactID]
	if !ok || art.Status != artifact.StatusReady {
		return CommentThread{}, ErrNotFound
	}
	author, ok := m.users[authorID]
	if !ok || author.Status != UserStatusActive {
		return CommentThread{}, ErrUserInactive
	}
	if artifactVersion <= 0 {
		artifactVersion = art.Version
	}

	now := time.Now().UTC()
	th := CommentThread{
		ID:              uuid.NewString(),
		ArtifactID:      artifactID,
		ArtifactVersion: artifactVersion,
		OriginalVersion: artifactVersion,
		AnchorType:      normType,
		AnchorData:      normAnchor,
		Status:          ThreadStatusOpen,
		CreatedBy:       authorID,
		CreatedByName:   author.Username,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	m.commentThreads[th.ID] = th

	root := Comment{
		ID:             uuid.NewString(),
		ThreadID:       th.ID,
		AuthorID:       authorID,
		AuthorUsername: author.Username,
		Body:           cleanBody,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	m.comments[root.ID] = root
	th.Comments = []Comment{root}
	return th, nil
}

func (m *MemoryStore) AddCommentReply(_ context.Context, artifactID, threadID string, parentCommentID *string, authorID, body string) (Comment, error) {
	cleanBody, err := SanitizeCommentBody(body)
	if err != nil {
		return Comment{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	th, ok := m.commentThreads[threadID]
	if !ok || th.ArtifactID != artifactID {
		return Comment{}, ErrNotFound
	}
	author, ok := m.users[authorID]
	if !ok || author.Status != UserStatusActive {
		return Comment{}, ErrUserInactive
	}

	var parentPtr *string
	if parentCommentID != nil && strings.TrimSpace(*parentCommentID) != "" {
		pid := strings.TrimSpace(*parentCommentID)
		pc, ok := m.comments[pid]
		if !ok || pc.ThreadID != threadID {
			return Comment{}, fmt.Errorf("%w: parent comment not found in thread", ErrNotFound)
		}
		parentPtr = &pid
	}

	now := time.Now().UTC()
	c := Comment{
		ID:              uuid.NewString(),
		ThreadID:        threadID,
		ParentCommentID: parentPtr,
		AuthorID:        authorID,
		AuthorUsername:  author.Username,
		Body:            cleanBody,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	m.comments[c.ID] = c
	th.UpdatedAt = now
	m.commentThreads[th.ID] = th
	return c, nil
}

func (m *MemoryStore) SetCommentThreadStatus(_ context.Context, artifactID, threadID, status, actorID string) (CommentThread, error) {
	if status != ThreadStatusOpen && status != ThreadStatusResolved {
		return CommentThread{}, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, status)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	th, ok := m.commentThreads[threadID]
	if !ok || th.ArtifactID != artifactID {
		return CommentThread{}, ErrNotFound
	}
	now := time.Now().UTC()
	th.Status = status
	th.UpdatedAt = now
	if status == ThreadStatusResolved {
		by := actorID
		th.ResolvedBy = &by
		th.ResolvedAt = &now
	} else {
		th.ResolvedBy = nil
		th.ResolvedByName = nil
		th.ResolvedAt = nil
	}
	m.commentThreads[th.ID] = th
	return m.hydrateThreadLocked(th), nil
}

func (m *MemoryStore) DeleteComment(_ context.Context, artifactID, commentID, actorID string, isArtifactOwner bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.comments[commentID]
	if !ok {
		return false, ErrNotFound
	}
	th, ok := m.commentThreads[c.ThreadID]
	if !ok || th.ArtifactID != artifactID {
		return false, ErrNotFound
	}
	if c.AuthorID != actorID && !isArtifactOwner {
		return false, ErrForbidden
	}

	if c.ParentCommentID == nil {
		for id, cm := range m.comments {
			if cm.ThreadID == th.ID {
				delete(m.comments, id)
			}
		}
		delete(m.commentThreads, th.ID)
		return true, nil
	}

	// Cascade delete descendants of this comment.
	toDelete := map[string]bool{commentID: true}
	changed := true
	for changed {
		changed = false
		for id, cm := range m.comments {
			if cm.ThreadID == th.ID && cm.ParentCommentID != nil && toDelete[*cm.ParentCommentID] && !toDelete[id] {
				toDelete[id] = true
				changed = true
			}
		}
	}
	for id := range toDelete {
		delete(m.comments, id)
	}
	th.UpdatedAt = time.Now().UTC()
	m.commentThreads[th.ID] = th
	return false, nil
}

func (m *MemoryStore) MigrateCommentThreads(_ context.Context, artifactID, ownerID string, migrations []CommentThreadMigration) ([]CommentThread, error) {
	if len(migrations) == 0 {
		return nil, fmt.Errorf("%w: migrations list must not be empty", ErrInvalidInput)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	art, ok := m.artifacts[artifactID]
	if !ok || art.OwnerID != ownerID || art.Status != artifact.StatusReady {
		return nil, ErrNotFound
	}

	// Validate all items first for transactional atomicity.
	type prepared struct {
		thread CommentThread
	}
	updates := make([]prepared, 0, len(migrations))
	now := time.Now().UTC()
	for _, mig := range migrations {
		th, ok := m.commentThreads[mig.ThreadID]
		if !ok || th.ArtifactID != artifactID {
			return nil, fmt.Errorf("%w: thread %s not found", ErrNotFound, mig.ThreadID)
		}
		nextType := th.AnchorType
		if mig.AnchorType != nil {
			nextType = *mig.AnchorType
		}
		nextAnchor := th.AnchorData
		if mig.AnchorData != nil {
			nextAnchor = *mig.AnchorData
		}
		normType, normAnchor, err := NormalizeAnchor(nextType, nextAnchor)
		if err != nil {
			return nil, err
		}
		targetVer := mig.TargetVersion
		if targetVer <= 0 {
			targetVer = art.Version
		}
		th.ArtifactVersion = targetVer
		th.AnchorType = normType
		th.AnchorData = normAnchor
		th.UpdatedAt = now
		updates = append(updates, prepared{thread: th})
	}

	out := make([]CommentThread, 0, len(updates))
	for _, u := range updates {
		m.commentThreads[u.thread.ID] = u.thread
		out = append(out, m.hydrateThreadLocked(u.thread))
	}
	return out, nil
}
