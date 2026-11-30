package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cubus.sh/artifact/internal/artifact"
	"cubus.sh/artifact/internal/auth"
	"cubus.sh/artifact/internal/store"
)

func (s *Server) registerCommentTools(ms *mcp.Server) {
	mcp.AddTool(ms, &mcp.Tool{
		Name:        "list_comments",
		Description: "List comment threads and nested replies on an artifact accessible to the caller. Pass version=0 (or omit) to inspect threads across all versions, including older versions awaiting migration.",
	}, s.handleListComments)

	mcp.AddTool(ms, &mcp.Tool{
		Name:        "reply_comment",
		Description: "Reply to an existing comment thread on an accessible artifact. Optionally specify parent_comment_id to reply directly to a specific comment inside the thread.",
	}, s.handleReplyComment)

	mcp.AddTool(ms, &mcp.Tool{
		Name:        "resolve_comment_thread",
		Description: "Mark a comment thread as resolved or reopen it (resolved=false).",
	}, s.handleResolveCommentThread)

	mcp.AddTool(ms, &mcp.Tool{
		Name:        "migrate_comments",
		Description: "Owner-only: manually migrate one or more comment threads from an older artifact version to the current (or specified) version, optionally updating their anchor_type and anchor_data (text quote or normalized PDF/image region).",
	}, s.handleMigrateComments)
}

type CommentView struct {
	ID              string  `json:"id"`
	ParentCommentID *string `json:"parent_comment_id,omitempty"`
	AuthorUsername  string  `json:"author_username"`
	Body            string  `json:"body"`
	CreatedAt       string  `json:"created_at"`
}

type CommentThreadView struct {
	ID              string              `json:"id"`
	ArtifactID      string              `json:"artifact_id"`
	ArtifactVersion int                 `json:"artifact_version"`
	OriginalVersion int                 `json:"original_version"`
	AnchorType      string              `json:"anchor_type"`
	AnchorData      store.CommentAnchor `json:"anchor_data"`
	Status          string              `json:"status"`
	CreatedBy       string              `json:"created_by"`
	ResolvedBy      *string             `json:"resolved_by,omitempty"`
	ResolvedAt      *string             `json:"resolved_at,omitempty"`
	CreatedAt       string              `json:"created_at"`
	UpdatedAt       string              `json:"updated_at"`
	Comments        []CommentView       `json:"comments"`
}

func toCommentView(c store.Comment) CommentView {
	return CommentView{
		ID:              c.ID,
		ParentCommentID: c.ParentCommentID,
		AuthorUsername:  c.AuthorUsername,
		Body:            c.Body,
		CreatedAt:       c.CreatedAt.UTC().Format(time.RFC3339),
	}
}

func toThreadView(th store.CommentThread) CommentThreadView {
	comments := make([]CommentView, 0, len(th.Comments))
	for _, c := range th.Comments {
		comments = append(comments, toCommentView(c))
	}
	var resolvedAt *string
	if th.ResolvedAt != nil {
		s := th.ResolvedAt.UTC().Format(time.RFC3339)
		resolvedAt = &s
	}
	return CommentThreadView{
		ID:              th.ID,
		ArtifactID:      th.ArtifactID,
		ArtifactVersion: th.ArtifactVersion,
		OriginalVersion: th.OriginalVersion,
		AnchorType:      th.AnchorType,
		AnchorData:      th.AnchorData,
		Status:          th.Status,
		CreatedBy:       th.CreatedByName,
		ResolvedBy:      th.ResolvedByName,
		ResolvedAt:      resolvedAt,
		CreatedAt:       th.CreatedAt.UTC().Format(time.RFC3339),
		UpdatedAt:       th.UpdatedAt.UTC().Format(time.RFC3339),
		Comments:        comments,
	}
}

func (s *Server) loadAccessibleArtifact(ctx context.Context, artifactID, userID string) (store.Artifact, error) {
	art, err := s.store.GetArtifact(ctx, strings.TrimSpace(artifactID))
	if err != nil {
		return store.Artifact{}, err
	}
	if art.Status != artifact.StatusReady {
		return store.Artifact{}, store.ErrNotFound
	}
	if art.Visibility == artifact.VisibilityPrivate && art.OwnerID != userID {
		return store.Artifact{}, store.ErrNotFound
	}
	return art, nil
}

type ListCommentsInput struct {
	ArtifactID string `json:"artifact_id" jsonschema:"Artifact ID whose comment threads to list."`
	Version    int    `json:"version,omitempty" jsonschema:"Optional artifact version filter. Omit or 0 to return threads across all versions."`
	Status     string `json:"status,omitempty" jsonschema:"Optional thread status filter: 'open', 'resolved', or 'all' (default 'all')."`
}

type ListCommentsOutput struct {
	ArtifactID     string              `json:"artifact_id"`
	CurrentVersion int                 `json:"current_version"`
	Count          int                 `json:"count"`
	Threads        []CommentThreadView `json:"threads"`
}

func (s *Server) handleListComments(ctx context.Context, _ *mcp.CallToolRequest, in ListCommentsInput) (*mcp.CallToolResult, ListCommentsOutput, error) {
	userID, err := requireScope(ctx, auth.ScopeRead)
	if err != nil {
		return nil, ListCommentsOutput{}, err
	}
	art, err := s.loadAccessibleArtifact(ctx, in.ArtifactID, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ListCommentsOutput{}, errors.New("artifact not found")
		}
		return nil, ListCommentsOutput{}, errors.New("failed to load artifact")
	}

	status := strings.ToLower(strings.TrimSpace(in.Status))
	if status == "all" {
		status = ""
	}
	if status != "" && status != store.ThreadStatusOpen && status != store.ThreadStatusResolved {
		return nil, ListCommentsOutput{}, fmt.Errorf("invalid status %q: expected 'open', 'resolved', or 'all'", in.Status)
	}

	threads, err := s.store.ListCommentThreads(ctx, art.ID, store.ListCommentThreadsFilter{
		Version: in.Version,
		Status:  status,
	})
	if err != nil {
		return nil, ListCommentsOutput{}, errors.New("failed to list comments")
	}

	views := make([]CommentThreadView, 0, len(threads))
	for _, th := range threads {
		views = append(views, toThreadView(th))
	}
	return nil, ListCommentsOutput{
		ArtifactID:     art.ID,
		CurrentVersion: art.Version,
		Count:          len(views),
		Threads:        views,
	}, nil
}

type ReplyCommentInput struct {
	ArtifactID      string  `json:"artifact_id" jsonschema:"Artifact ID containing the thread."`
	ThreadID        string  `json:"thread_id" jsonschema:"Comment thread UUID to reply to."`
	ParentCommentID *string `json:"parent_comment_id,omitempty" jsonschema:"Optional parent comment UUID inside this thread for nested replies."`
	Body            string  `json:"body" jsonschema:"Reply text content (1..10000 characters)."`
}

type ReplyCommentOutput struct {
	ThreadID string      `json:"thread_id"`
	Comment  CommentView `json:"comment"`
}

func (s *Server) handleReplyComment(ctx context.Context, _ *mcp.CallToolRequest, in ReplyCommentInput) (*mcp.CallToolResult, ReplyCommentOutput, error) {
	userID, err := requireScope(ctx, auth.ScopeWrite)
	if err != nil {
		return nil, ReplyCommentOutput{}, err
	}
	art, err := s.loadAccessibleArtifact(ctx, in.ArtifactID, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ReplyCommentOutput{}, errors.New("artifact not found")
		}
		return nil, ReplyCommentOutput{}, errors.New("failed to load artifact")
	}

	reply, err := s.store.AddCommentReply(ctx, art.ID, strings.TrimSpace(in.ThreadID), in.ParentCommentID, userID, in.Body)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ReplyCommentOutput{}, errors.New("comment thread or parent comment not found")
		}
		if errors.Is(err, store.ErrInvalidInput) {
			return nil, ReplyCommentOutput{}, err
		}
		return nil, ReplyCommentOutput{}, errors.New("failed to post reply")
	}

	return nil, ReplyCommentOutput{
		ThreadID: reply.ThreadID,
		Comment:  toCommentView(reply),
	}, nil
}

type ResolveCommentThreadInput struct {
	ArtifactID string `json:"artifact_id" jsonschema:"Artifact ID containing the thread."`
	ThreadID   string `json:"thread_id" jsonschema:"Comment thread UUID to update."`
	Resolved   *bool  `json:"resolved,omitempty" jsonschema:"True to mark resolved (default), false to reopen."`
}

func (s *Server) handleResolveCommentThread(ctx context.Context, _ *mcp.CallToolRequest, in ResolveCommentThreadInput) (*mcp.CallToolResult, CommentThreadView, error) {
	userID, err := requireScope(ctx, auth.ScopeWrite)
	if err != nil {
		return nil, CommentThreadView{}, err
	}
	art, err := s.loadAccessibleArtifact(ctx, in.ArtifactID, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, CommentThreadView{}, errors.New("artifact not found")
		}
		return nil, CommentThreadView{}, errors.New("failed to load artifact")
	}

	th, err := s.store.GetCommentThread(ctx, art.ID, strings.TrimSpace(in.ThreadID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, CommentThreadView{}, errors.New("comment thread not found")
		}
		return nil, CommentThreadView{}, errors.New("failed to load comment thread")
	}
	if art.OwnerID != userID && th.CreatedBy != userID {
		return nil, CommentThreadView{}, errors.New("only the artifact owner or thread author can change thread status")
	}

	status := store.ThreadStatusResolved
	if in.Resolved != nil && !*in.Resolved {
		status = store.ThreadStatusOpen
	}

	updated, err := s.store.SetCommentThreadStatus(ctx, art.ID, th.ID, status, userID)
	if err != nil {
		return nil, CommentThreadView{}, errors.New("failed to update thread status")
	}
	return nil, toThreadView(updated), nil
}

type MigrateThreadItem struct {
	ThreadID      string               `json:"thread_id" jsonschema:"UUID of the comment thread to migrate."`
	TargetVersion int                  `json:"target_version,omitempty" jsonschema:"Target artifact version (defaults to the artifact's current version when omitted or <= 0)."`
	AnchorType    *string              `json:"anchor_type,omitempty" jsonschema:"Optional new anchor type: 'general', 'text', or 'region'. Preserves existing type if omitted."`
	AnchorData    *store.CommentAnchor `json:"anchor_data,omitempty" jsonschema:"Optional updated anchor payload (e.g. updated quote/page/x/y/w/h). Preserves existing anchor if omitted."`
}

type MigrateCommentsInput struct {
	ArtifactID string              `json:"artifact_id" jsonschema:"Owned artifact ID whose comment threads to migrate."`
	Migrations []MigrateThreadItem `json:"migrations" jsonschema:"List of thread migrations to apply atomically."`
}

type MigrateCommentsOutput struct {
	ArtifactID     string              `json:"artifact_id"`
	CurrentVersion int                 `json:"current_version"`
	MigratedCount  int                 `json:"migrated_count"`
	Threads        []CommentThreadView `json:"threads"`
}

func (s *Server) handleMigrateComments(ctx context.Context, _ *mcp.CallToolRequest, in MigrateCommentsInput) (*mcp.CallToolResult, MigrateCommentsOutput, error) {
	userID, err := requireScope(ctx, auth.ScopeWrite)
	if err != nil {
		return nil, MigrateCommentsOutput{}, err
	}
	art, err := s.store.GetArtifactForOwner(ctx, strings.TrimSpace(in.ArtifactID), userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, MigrateCommentsOutput{}, errors.New("artifact not found")
		}
		return nil, MigrateCommentsOutput{}, errors.New("failed to load artifact")
	}
	if len(in.Migrations) == 0 {
		return nil, MigrateCommentsOutput{}, errors.New("migrations list must not be empty")
	}

	migs := make([]store.CommentThreadMigration, 0, len(in.Migrations))
	for _, item := range in.Migrations {
		migs = append(migs, store.CommentThreadMigration{
			ThreadID:      strings.TrimSpace(item.ThreadID),
			TargetVersion: item.TargetVersion,
			AnchorType:    item.AnchorType,
			AnchorData:    item.AnchorData,
		})
	}

	updated, err := s.store.MigrateCommentThreads(ctx, art.ID, userID, migs)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrInvalidInput) {
			return nil, MigrateCommentsOutput{}, err
		}
		return nil, MigrateCommentsOutput{}, errors.New("failed to migrate comment threads")
	}

	views := make([]CommentThreadView, 0, len(updated))
	for _, th := range updated {
		views = append(views, toThreadView(th))
	}
	return nil, MigrateCommentsOutput{
		ArtifactID:     art.ID,
		CurrentVersion: art.Version,
		MigratedCount:  len(views),
		Threads:        views,
	}, nil
}
