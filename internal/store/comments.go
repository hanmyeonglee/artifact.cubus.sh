package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	AnchorTypeGeneral = "general"
	AnchorTypeText    = "text"
	AnchorTypeRegion  = "region"

	ThreadStatusOpen     = "open"
	ThreadStatusResolved = "resolved"

	MaxCommentBodyRunes   = 10000
	MaxAnchorQuoteRunes   = 2000
	MaxAnchorContextRunes = 200
)

type CommentAnchor struct {
	Quote  string   `json:"quote,omitempty"`
	Prefix string   `json:"prefix,omitempty"`
	Suffix string   `json:"suffix,omitempty"`
	Page   int      `json:"page,omitempty"`
	X      *float64 `json:"x,omitempty"`
	Y      *float64 `json:"y,omitempty"`
	W      *float64 `json:"w,omitempty"`
	H      *float64 `json:"h,omitempty"`
}

type Comment struct {
	ID              string    `json:"id"`
	ThreadID        string    `json:"thread_id"`
	ParentCommentID *string   `json:"parent_comment_id,omitempty"`
	AuthorID        string    `json:"author_id"`
	AuthorUsername  string    `json:"author_username"`
	Body            string    `json:"body"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type CommentThread struct {
	ID              string        `json:"id"`
	ArtifactID      string        `json:"artifact_id"`
	ArtifactVersion int           `json:"artifact_version"`
	OriginalVersion int           `json:"original_version"`
	AnchorType      string        `json:"anchor_type"`
	AnchorData      CommentAnchor `json:"anchor_data"`
	Status          string        `json:"status"`
	CreatedBy       string        `json:"created_by"`
	CreatedByName   string        `json:"created_by_username"`
	ResolvedBy      *string       `json:"resolved_by,omitempty"`
	ResolvedByName  *string       `json:"resolved_by_username,omitempty"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
	UpdatedAt       time.Time     `json:"updated_at"`
	Comments        []Comment     `json:"comments"`
}

type ListCommentThreadsFilter struct {
	Version int    // 0 means all versions
	Status  string // "", "open", "resolved"
}

type CommentThreadMigration struct {
	ThreadID      string
	TargetVersion int
	AnchorType    *string
	AnchorData    *CommentAnchor
}

func SanitizeCommentBody(raw string) (string, error) {
	body := strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n"))
	if body == "" {
		return "", fmt.Errorf("%w: comment body must not be empty", ErrInvalidInput)
	}
	if utf8.RuneCountInString(body) > MaxCommentBodyRunes {
		return "", fmt.Errorf("%w: comment body exceeds %d characters", ErrInvalidInput, MaxCommentBodyRunes)
	}
	return body, nil
}

func NormalizeAnchor(anchorType string, anchor CommentAnchor) (string, CommentAnchor, error) {
	t := strings.ToLower(strings.TrimSpace(anchorType))
	if t == "" {
		t = AnchorTypeGeneral
	}

	switch t {
	case AnchorTypeGeneral:
		return AnchorTypeGeneral, CommentAnchor{}, nil

	case AnchorTypeText:
		quote := strings.TrimSpace(anchor.Quote)
		if quote == "" {
			return "", CommentAnchor{}, fmt.Errorf("%w: text anchor requires non-empty quote", ErrInvalidInput)
		}
		if utf8.RuneCountInString(quote) > MaxAnchorQuoteRunes {
			quote = truncateRunes(quote, MaxAnchorQuoteRunes)
		}
		prefix := truncateRunes(strings.TrimSpace(anchor.Prefix), MaxAnchorContextRunes)
		suffix := truncateRunes(strings.TrimSpace(anchor.Suffix), MaxAnchorContextRunes)
		page := anchor.Page
		if page < 0 {
			return "", CommentAnchor{}, fmt.Errorf("%w: page must be >= 0", ErrInvalidInput)
		}
		return AnchorTypeText, CommentAnchor{
			Quote:  quote,
			Prefix: prefix,
			Suffix: suffix,
			Page:   page,
		}, nil

	case AnchorTypeRegion:
		if anchor.X == nil || anchor.Y == nil || anchor.W == nil || anchor.H == nil {
			return "", CommentAnchor{}, fmt.Errorf("%w: region anchor requires x, y, w, h coordinates", ErrInvalidInput)
		}
		x, y, w, h := *anchor.X, *anchor.Y, *anchor.W, *anchor.H
		if math.IsNaN(x) || math.IsNaN(y) || math.IsNaN(w) || math.IsNaN(h) ||
			math.IsInf(x, 0) || math.IsInf(y, 0) || math.IsInf(w, 0) || math.IsInf(h, 0) {
			return "", CommentAnchor{}, fmt.Errorf("%w: region coordinates must be finite numbers", ErrInvalidInput)
		}
		if x < 0 || y < 0 || x > 1 || y > 1 || w <= 0 || h <= 0 || w > 1 || h > 1 || x+w > 1.005 || y+h > 1.005 {
			return "", CommentAnchor{}, fmt.Errorf("%w: region coordinates must be normalized in [0, 1]", ErrInvalidInput)
		}
		if x+w > 1 {
			w = 1 - x
		}
		if y+h > 1 {
			h = 1 - y
		}
		page := anchor.Page
		if page < 0 {
			return "", CommentAnchor{}, fmt.Errorf("%w: page must be >= 0", ErrInvalidInput)
		}
		nx, ny, nw, nh := x, y, w, h
		return AnchorTypeRegion, CommentAnchor{
			Page:  page,
			X:     &nx,
			Y:     &ny,
			W:     &nw,
			H:     &nh,
			Quote: truncateRunes(strings.TrimSpace(anchor.Quote), MaxAnchorContextRunes),
		}, nil

	default:
		return "", CommentAnchor{}, fmt.Errorf("%w: invalid anchor_type %q (expected general, text, or region)", ErrInvalidInput, anchorType)
	}
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= max {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func (s *PGStore) ListCommentThreads(ctx context.Context, artifactID string, filter ListCommentThreadsFilter) ([]CommentThread, error) {
	var conds []string
	var args []any
	conds = append(conds, "t.artifact_id = $1")
	args = append(args, artifactID)

	if filter.Version > 0 {
		args = append(args, filter.Version)
		conds = append(conds, fmt.Sprintf("t.artifact_version = $%d", len(args)))
	}
	if filter.Status == ThreadStatusOpen || filter.Status == ThreadStatusResolved {
		args = append(args, filter.Status)
		conds = append(conds, fmt.Sprintf("t.status = $%d", len(args)))
	}

	query := `
		SELECT t.id::text, t.artifact_id, t.artifact_version, t.original_version,
		       t.anchor_type, t.anchor_data, t.status,
		       t.created_by::text, cu.username,
		       t.resolved_by::text, ru.username, t.resolved_at,
		       t.created_at, t.updated_at
		FROM artifact_comment_threads t
		JOIN users cu ON cu.id = t.created_by
		LEFT JOIN users ru ON ru.id = t.resolved_by
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY t.created_at ASC
	`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	threads := make([]CommentThread, 0)
	threadIdx := make(map[string]int)
	threadIDs := make([]string, 0)
	for rows.Next() {
		var th CommentThread
		var anchorRaw []byte
		if err := rows.Scan(
			&th.ID, &th.ArtifactID, &th.ArtifactVersion, &th.OriginalVersion,
			&th.AnchorType, &anchorRaw, &th.Status,
			&th.CreatedBy, &th.CreatedByName,
			&th.ResolvedBy, &th.ResolvedByName, &th.ResolvedAt,
			&th.CreatedAt, &th.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if len(anchorRaw) > 0 {
			_ = json.Unmarshal(anchorRaw, &th.AnchorData)
		}
		th.Comments = make([]Comment, 0)
		threadIdx[th.ID] = len(threads)
		threadIDs = append(threadIDs, th.ID)
		threads = append(threads, th)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(threadIDs) == 0 {
		return threads, nil
	}

	cRows, err := s.pool.Query(ctx, `
		SELECT c.id::text, c.thread_id::text, c.parent_comment_id::text,
		       c.author_id::text, u.username, c.body, c.created_at, c.updated_at
		FROM artifact_comments c
		JOIN users u ON u.id = c.author_id
		WHERE c.thread_id = ANY($1::uuid[])
		ORDER BY c.created_at ASC, c.id ASC
	`, threadIDs)
	if err != nil {
		return nil, err
	}
	defer cRows.Close()

	for cRows.Next() {
		var c Comment
		if err := cRows.Scan(
			&c.ID, &c.ThreadID, &c.ParentCommentID,
			&c.AuthorID, &c.AuthorUsername, &c.Body, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if idx, ok := threadIdx[c.ThreadID]; ok {
			threads[idx].Comments = append(threads[idx].Comments, c)
		}
	}
	return threads, cRows.Err()
}

func (s *PGStore) GetCommentThread(ctx context.Context, artifactID, threadID string) (CommentThread, error) {
	if _, err := uuid.Parse(threadID); err != nil {
		return CommentThread{}, ErrNotFound
	}
	var th CommentThread
	var anchorRaw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT t.id::text, t.artifact_id, t.artifact_version, t.original_version,
		       t.anchor_type, t.anchor_data, t.status,
		       t.created_by::text, cu.username,
		       t.resolved_by::text, ru.username, t.resolved_at,
		       t.created_at, t.updated_at
		FROM artifact_comment_threads t
		JOIN users cu ON cu.id = t.created_by
		LEFT JOIN users ru ON ru.id = t.resolved_by
		WHERE t.artifact_id = $1 AND t.id = $2::uuid
	`, artifactID, threadID).Scan(
		&th.ID, &th.ArtifactID, &th.ArtifactVersion, &th.OriginalVersion,
		&th.AnchorType, &anchorRaw, &th.Status,
		&th.CreatedBy, &th.CreatedByName,
		&th.ResolvedBy, &th.ResolvedByName, &th.ResolvedAt,
		&th.CreatedAt, &th.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return CommentThread{}, ErrNotFound
	}
	if err != nil {
		return CommentThread{}, err
	}
	if len(anchorRaw) > 0 {
		_ = json.Unmarshal(anchorRaw, &th.AnchorData)
	}
	th.Comments = make([]Comment, 0)

	cRows, err := s.pool.Query(ctx, `
		SELECT c.id::text, c.thread_id::text, c.parent_comment_id::text,
		       c.author_id::text, u.username, c.body, c.created_at, c.updated_at
		FROM artifact_comments c
		JOIN users u ON u.id = c.author_id
		WHERE c.thread_id = $1::uuid
		ORDER BY c.created_at ASC, c.id ASC
	`, threadID)
	if err != nil {
		return CommentThread{}, err
	}
	defer cRows.Close()

	for cRows.Next() {
		var c Comment
		if err := cRows.Scan(
			&c.ID, &c.ThreadID, &c.ParentCommentID,
			&c.AuthorID, &c.AuthorUsername, &c.Body, &c.CreatedAt, &c.UpdatedAt,
		); err != nil {
			return CommentThread{}, err
		}
		th.Comments = append(th.Comments, c)
	}
	return th, cRows.Err()
}

func (s *PGStore) CreateCommentThread(ctx context.Context, artifactID string, artifactVersion int, authorID, anchorType string, anchor CommentAnchor, body string) (CommentThread, error) {
	cleanBody, err := SanitizeCommentBody(body)
	if err != nil {
		return CommentThread{}, err
	}
	normType, normAnchor, err := NormalizeAnchor(anchorType, anchor)
	if err != nil {
		return CommentThread{}, err
	}
	anchorJSON, err := json.Marshal(normAnchor)
	if err != nil {
		return CommentThread{}, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return CommentThread{}, err
	}
	defer tx.Rollback(ctx)

	var currentVersion int
	if err := tx.QueryRow(ctx, `SELECT version FROM artifacts WHERE id = $1 AND status = 'ready'`, artifactID).Scan(&currentVersion); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CommentThread{}, ErrNotFound
		}
		return CommentThread{}, err
	}
	if artifactVersion <= 0 {
		artifactVersion = currentVersion
	}

	var authorUsername string
	if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id = $1::uuid AND status = 'active'`, authorID).Scan(&authorUsername); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CommentThread{}, ErrUserInactive
		}
		return CommentThread{}, err
	}

	var th CommentThread
	err = tx.QueryRow(ctx, `
		INSERT INTO artifact_comment_threads (artifact_id, artifact_version, original_version, anchor_type, anchor_data, status, created_by)
		VALUES ($1, $2, $2, $3, $4::jsonb, 'open', $5::uuid)
		RETURNING id::text, artifact_id, artifact_version, original_version, anchor_type, status, created_by::text, created_at, updated_at
	`, artifactID, artifactVersion, normType, string(anchorJSON), authorID).Scan(
		&th.ID, &th.ArtifactID, &th.ArtifactVersion, &th.OriginalVersion,
		&th.AnchorType, &th.Status, &th.CreatedBy, &th.CreatedAt, &th.UpdatedAt,
	)
	if err != nil {
		return CommentThread{}, err
	}
	th.AnchorData = normAnchor
	th.CreatedByName = authorUsername

	var root Comment
	err = tx.QueryRow(ctx, `
		INSERT INTO artifact_comments (thread_id, parent_comment_id, author_id, body)
		VALUES ($1::uuid, NULL, $2::uuid, $3)
		RETURNING id::text, thread_id::text, author_id::text, body, created_at, updated_at
	`, th.ID, authorID, cleanBody).Scan(
		&root.ID, &root.ThreadID, &root.AuthorID, &root.Body, &root.CreatedAt, &root.UpdatedAt,
	)
	if err != nil {
		return CommentThread{}, err
	}
	root.AuthorUsername = authorUsername
	th.Comments = []Comment{root}

	if err := tx.Commit(ctx); err != nil {
		return CommentThread{}, err
	}
	return th, nil
}

func (s *PGStore) AddCommentReply(ctx context.Context, artifactID, threadID string, parentCommentID *string, authorID, body string) (Comment, error) {
	if _, err := uuid.Parse(threadID); err != nil {
		return Comment{}, ErrNotFound
	}
	cleanBody, err := SanitizeCommentBody(body)
	if err != nil {
		return Comment{}, err
	}
	var parentUUID any
	if parentCommentID != nil && strings.TrimSpace(*parentCommentID) != "" {
		pid := strings.TrimSpace(*parentCommentID)
		if _, err := uuid.Parse(pid); err != nil {
			return Comment{}, fmt.Errorf("%w: invalid parent_comment_id", ErrInvalidInput)
		}
		parentUUID = pid
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Comment{}, err
	}
	defer tx.Rollback(ctx)

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM artifact_comment_threads WHERE id = $1::uuid AND artifact_id = $2)`, threadID, artifactID).Scan(&exists); err != nil {
		return Comment{}, err
	}
	if !exists {
		return Comment{}, ErrNotFound
	}

	if parentUUID != nil {
		var parentInThread bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM artifact_comments WHERE id = $1::uuid AND thread_id = $2::uuid)`, parentUUID, threadID).Scan(&parentInThread); err != nil {
			return Comment{}, err
		}
		if !parentInThread {
			return Comment{}, fmt.Errorf("%w: parent comment not found in thread", ErrNotFound)
		}
	}

	var authorUsername string
	if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id = $1::uuid AND status = 'active'`, authorID).Scan(&authorUsername); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Comment{}, ErrUserInactive
		}
		return Comment{}, err
	}

	var c Comment
	err = tx.QueryRow(ctx, `
		INSERT INTO artifact_comments (thread_id, parent_comment_id, author_id, body)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4)
		RETURNING id::text, thread_id::text, parent_comment_id::text, author_id::text, body, created_at, updated_at
	`, threadID, parentUUID, authorID, cleanBody).Scan(
		&c.ID, &c.ThreadID, &c.ParentCommentID, &c.AuthorID, &c.Body, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return Comment{}, err
	}
	c.AuthorUsername = authorUsername

	if _, err := tx.Exec(ctx, `UPDATE artifact_comment_threads SET updated_at = now() WHERE id = $1::uuid`, threadID); err != nil {
		return Comment{}, err
	}

	return c, tx.Commit(ctx)
}

func (s *PGStore) SetCommentThreadStatus(ctx context.Context, artifactID, threadID, status, actorID string) (CommentThread, error) {
	if _, err := uuid.Parse(threadID); err != nil {
		return CommentThread{}, ErrNotFound
	}
	if status != ThreadStatusOpen && status != ThreadStatusResolved {
		return CommentThread{}, fmt.Errorf("%w: invalid status %q", ErrInvalidInput, status)
	}

	var tagRows int64
	if status == ThreadStatusResolved {
		tag, err := s.pool.Exec(ctx, `
			UPDATE artifact_comment_threads
			SET status = 'resolved', resolved_by = $3::uuid, resolved_at = now(), updated_at = now()
			WHERE artifact_id = $1 AND id = $2::uuid
		`, artifactID, threadID, actorID)
		if err != nil {
			return CommentThread{}, err
		}
		tagRows = tag.RowsAffected()
	} else {
		tag, err := s.pool.Exec(ctx, `
			UPDATE artifact_comment_threads
			SET status = 'open', resolved_by = NULL, resolved_at = NULL, updated_at = now()
			WHERE artifact_id = $1 AND id = $2::uuid
		`, artifactID, threadID)
		if err != nil {
			return CommentThread{}, err
		}
		tagRows = tag.RowsAffected()
	}
	if tagRows == 0 {
		return CommentThread{}, ErrNotFound
	}
	return s.GetCommentThread(ctx, artifactID, threadID)
}

func (s *PGStore) DeleteComment(ctx context.Context, artifactID, commentID, actorID string, isArtifactOwner bool) (bool, error) {
	if _, err := uuid.Parse(commentID); err != nil {
		return false, ErrNotFound
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	var threadID, authorID string
	var parentID *string
	err = tx.QueryRow(ctx, `
		SELECT c.thread_id::text, c.author_id::text, c.parent_comment_id::text
		FROM artifact_comments c
		JOIN artifact_comment_threads t ON t.id = c.thread_id
		WHERE t.artifact_id = $1 AND c.id = $2::uuid
	`, artifactID, commentID).Scan(&threadID, &authorID, &parentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if authorID != actorID && !isArtifactOwner {
		return false, ErrForbidden
	}

	if parentID == nil {
		// Deleting root comment deletes the entire thread.
		if _, err := tx.Exec(ctx, `DELETE FROM artifact_comment_threads WHERE id = $1::uuid`, threadID); err != nil {
			return false, err
		}
		return true, tx.Commit(ctx)
	}

	if _, err := tx.Exec(ctx, `DELETE FROM artifact_comments WHERE id = $1::uuid`, commentID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE artifact_comment_threads SET updated_at = now() WHERE id = $1::uuid`, threadID); err != nil {
		return false, err
	}
	return false, tx.Commit(ctx)
}

func (s *PGStore) MigrateCommentThreads(ctx context.Context, artifactID, ownerID string, migrations []CommentThreadMigration) ([]CommentThread, error) {
	if len(migrations) == 0 {
		return nil, fmt.Errorf("%w: migrations list must not be empty", ErrInvalidInput)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var currentVersion int
	err = tx.QueryRow(ctx, `
		SELECT version FROM artifacts
		WHERE id = $1 AND owner_id = $2::uuid AND status = 'ready'
	`, artifactID, ownerID).Scan(&currentVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	updatedIDs := make([]string, 0, len(migrations))
	for _, m := range migrations {
		if _, err := uuid.Parse(m.ThreadID); err != nil {
			return nil, fmt.Errorf("%w: invalid thread_id %q", ErrNotFound, m.ThreadID)
		}
		var existingType string
		var existingAnchorRaw []byte
		err := tx.QueryRow(ctx, `
			SELECT anchor_type, anchor_data
			FROM artifact_comment_threads
			WHERE id = $1::uuid AND artifact_id = $2
			FOR UPDATE
		`, m.ThreadID, artifactID).Scan(&existingType, &existingAnchorRaw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: thread %s not found", ErrNotFound, m.ThreadID)
		}
		if err != nil {
			return nil, err
		}

		var existingAnchor CommentAnchor
		if len(existingAnchorRaw) > 0 {
			_ = json.Unmarshal(existingAnchorRaw, &existingAnchor)
		}

		nextType := existingType
		if m.AnchorType != nil {
			nextType = *m.AnchorType
		}
		nextAnchor := existingAnchor
		if m.AnchorData != nil {
			nextAnchor = *m.AnchorData
		}
		normType, normAnchor, err := NormalizeAnchor(nextType, nextAnchor)
		if err != nil {
			return nil, err
		}
		anchorJSON, err := json.Marshal(normAnchor)
		if err != nil {
			return nil, err
		}

		targetVer := m.TargetVersion
		if targetVer <= 0 {
			targetVer = currentVersion
		}

		if _, err := tx.Exec(ctx, `
			UPDATE artifact_comment_threads
			SET artifact_version = $1,
			    anchor_type = $2,
			    anchor_data = $3::jsonb,
			    updated_at = now()
			WHERE id = $4::uuid AND artifact_id = $5
		`, targetVer, normType, string(anchorJSON), m.ThreadID, artifactID); err != nil {
			return nil, err
		}
		updatedIDs = append(updatedIDs, m.ThreadID)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	out := make([]CommentThread, 0, len(updatedIDs))
	for _, tid := range updatedIDs {
		th, err := s.GetCommentThread(ctx, artifactID, tid)
		if err != nil {
			return nil, err
		}
		out = append(out, th)
	}
	return out, nil
}
