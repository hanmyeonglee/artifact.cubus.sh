package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"cubus.sh/artifact/internal/artifact"
	"cubus.sh/artifact/internal/auth"
	"cubus.sh/artifact/internal/store"
)

const maxCommentJSONBytes = 64 << 10 // 64 KiB

type commentsListResponse struct {
	ArtifactID     string                `json:"artifact_id"`
	CurrentVersion int                   `json:"current_version"`
	CanComment     bool                  `json:"can_comment"`
	IsOwner        bool                  `json:"is_owner"`
	CurrentUserID  string                `json:"current_user_id,omitempty"`
	Threads        []store.CommentThread `json:"threads"`
}

func (s *Server) handleListArtifactComments(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Cookie")

	id := strings.TrimSpace(r.PathValue("id"))
	art, userPtr, ok := s.loadViewableArtifact(r, id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "artifact not found"})
		return
	}

	var verFilter int
	if rawVer := strings.TrimSpace(r.URL.Query().Get("version")); rawVer != "" && rawVer != "all" {
		v, err := strconv.Atoi(rawVer)
		if err != nil || v < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid version parameter"})
			return
		}
		verFilter = v
	}
	statusFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))
	if statusFilter == "all" {
		statusFilter = ""
	}
	if statusFilter != "" && statusFilter != store.ThreadStatusOpen && statusFilter != store.ThreadStatusResolved {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid status parameter"})
		return
	}

	threads, err := s.store.ListCommentThreads(r.Context(), art.ID, store.ListCommentThreadsFilter{
		Version: verFilter,
		Status:  statusFilter,
	})
	if err != nil {
		s.logger.Error("list comments failed", "artifact_id", art.ID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load comments"})
		return
	}

	resp := commentsListResponse{
		ArtifactID:     art.ID,
		CurrentVersion: art.Version,
		CanComment:     userPtr != nil,
		IsOwner:        userPtr != nil && userPtr.ID == art.OwnerID,
		Threads:        threads,
	}
	if userPtr != nil {
		resp.CurrentUserID = userPtr.ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) requireCommentAuth(w http.ResponseWriter, r *http.Request) (store.Artifact, store.User, bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Cookie")

	sess, user, loggedIn := s.sessions.Current(r.Context(), r)
	if !loggedIn {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in required to comment"})
		return store.Artifact{}, store.User{}, false
	}
	if !auth.VerifyCSRFToken(sess.CSRFToken, r.Header.Get("X-CSRF-Token")) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid CSRF token"})
		return store.Artifact{}, store.User{}, false
	}

	id := strings.TrimSpace(r.PathValue("id"))
	art, err := s.store.GetArtifact(r.Context(), id)
	if err != nil || art.Status != artifact.StatusReady {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "artifact not found"})
		return store.Artifact{}, store.User{}, false
	}
	if art.Visibility == artifact.VisibilityPrivate && art.OwnerID != user.ID {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "artifact not found"})
		return store.Artifact{}, store.User{}, false
	}
	return art, user, true
}

type createCommentRequest struct {
	AnchorType string              `json:"anchor_type"`
	AnchorData store.CommentAnchor `json:"anchor_data"`
	Body       string              `json:"body"`
}

func (s *Server) handleCreateArtifactComment(w http.ResponseWriter, r *http.Request) {
	art, user, ok := s.requireCommentAuth(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCommentJSONBytes)
	var req createCommentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}

	th, err := s.store.CreateCommentThread(r.Context(), art.ID, art.Version, user.ID, req.AnchorType, req.AnchorData, req.Body)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidInput):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "artifact not found"})
		default:
			s.logger.Error("create comment thread failed", "artifact_id", art.ID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create comment"})
		}
		return
	}
	writeJSON(w, http.StatusCreated, th)
}

type createReplyRequest struct {
	ParentCommentID *string `json:"parent_comment_id,omitempty"`
	Body            string  `json:"body"`
}

func (s *Server) handleCreateCommentReply(w http.ResponseWriter, r *http.Request) {
	art, user, ok := s.requireCommentAuth(w, r)
	if !ok {
		return
	}

	threadID := strings.TrimSpace(r.PathValue("threadId"))
	r.Body = http.MaxBytesReader(w, r.Body, maxCommentJSONBytes)
	var req createReplyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}

	reply, err := s.store.AddCommentReply(r.Context(), art.ID, threadID, req.ParentCommentID, user.ID, req.Body)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalidInput):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "thread or parent comment not found"})
		default:
			s.logger.Error("create comment reply failed", "artifact_id", art.ID, "thread_id", threadID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to post reply"})
		}
		return
	}
	writeJSON(w, http.StatusCreated, reply)
}

type patchThreadRequest struct {
	Status string `json:"status"`
}

func (s *Server) handlePatchCommentThread(w http.ResponseWriter, r *http.Request) {
	art, user, ok := s.requireCommentAuth(w, r)
	if !ok {
		return
	}

	threadID := strings.TrimSpace(r.PathValue("threadId"))
	th, err := s.store.GetCommentThread(r.Context(), art.ID, threadID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "comment thread not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load comment thread"})
		return
	}
	if art.OwnerID != user.ID && th.CreatedBy != user.ID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the artifact owner or thread author can update thread status"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCommentJSONBytes)
	var req patchThreadRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}

	updated, err := s.store.SetCommentThreadStatus(r.Context(), art.ID, threadID, strings.ToLower(strings.TrimSpace(req.Status)), user.ID)
	if err != nil {
		if errors.Is(err, store.ErrInvalidInput) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update thread"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteArtifactComment(w http.ResponseWriter, r *http.Request) {
	art, user, ok := s.requireCommentAuth(w, r)
	if !ok {
		return
	}

	commentID := strings.TrimSpace(r.PathValue("commentId"))
	threadDeleted, err := s.store.DeleteComment(r.Context(), art.ID, commentID, user.ID, art.OwnerID == user.ID)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "comment not found"})
		case errors.Is(err, store.ErrForbidden):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the comment author or artifact owner can delete this comment"})
		default:
			s.logger.Error("delete comment failed", "artifact_id", art.ID, "comment_id", commentID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to delete comment"})
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":        true,
		"thread_deleted": threadDeleted,
	})
}
