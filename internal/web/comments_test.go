package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"cubus.sh/artifact/internal/auth"
	"cubus.sh/artifact/internal/mcpserver"
	"cubus.sh/artifact/internal/store"
)

var viewerCSRFRe = regexp.MustCompile(`data-csrf-token="([^"]*)"`)

func extractViewerCSRF(t *testing.T, html string) string {
	t.Helper()
	m := viewerCSRFRe.FindStringSubmatch(html)
	if len(m) != 2 || m[1] == "" {
		t.Fatalf("data-csrf-token not found in viewer HTML")
	}
	return m[1]
}

func TestPDFViewerUsesCustomPDFJSShell(t *testing.T) {
	env := newTestEnv(t)
	aliceToken := env.obtainOAuthAccessToken(t, "alice", "alice-strong-password-123", []string{auth.ScopeRead, auth.ScopeWrite})
	aliceMCP := env.connectMCP(t, aliceToken)

	pdfBytes := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
	res, pdfArt := callToolJSON[mcpserver.ArtifactView](t, aliceMCP, "publish_artifact", map[string]any{
		"title":        "Architecture Spec",
		"content_type": "application/pdf",
		"visibility":   "public",
		"encoding":     "base64",
		"content":      base64.StdEncoding.EncodeToString(pdfBytes),
	})
	if res.IsError {
		t.Fatalf("publish pdf failed: %+v", res.Content)
	}

	resp, err := http.Get(env.baseURL + "/v/" + pdfArt.ID)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for public PDF viewer, got %d", resp.StatusCode)
	}
	html := string(body)
	if !strings.Contains(html, `id="pdf-shell"`) || !strings.Contains(html, `/static/pdf-viewer.js`) {
		t.Fatalf("expected custom PDF.js viewer shell, got: %s", html)
	}
	if strings.Contains(html, `<iframe id="artifact-frame"`) {
		t.Fatalf("PDF viewer must not fall back to raw browser iframe")
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "https://cdn.jsdelivr.net") || !strings.Contains(csp, "worker-src 'self' blob:") {
		t.Fatalf("expected PDFViewerCSP header, got: %s", csp)
	}
}

func TestCommentsThreadedWorkflowAndMCPMigration(t *testing.T) {
	env := newTestEnv(t)
	aliceToken := env.obtainOAuthAccessToken(t, "alice", "alice-strong-password-123", []string{auth.ScopeRead, auth.ScopeWrite})
	aliceMCP := env.connectMCP(t, aliceToken)
	bobToken := env.obtainOAuthAccessToken(t, "bob", "bob-strong-password-1234", []string{auth.ScopeRead, auth.ScopeWrite})
	bobMCP := env.connectMCP(t, bobToken)

	// Alice publishes a public Markdown artifact (v1) and a private one.
	res, pubArt := callToolJSON[mcpserver.ArtifactView](t, aliceMCP, "publish_artifact", map[string]any{
		"title":        "Design Doc",
		"content_type": "text/markdown",
		"visibility":   "public",
		"content":      "# Intro\n\nThis section needs careful review before launch.",
	})
	if res.IsError || pubArt.Version != 1 {
		t.Fatalf("publish public doc failed: %+v", res.Content)
	}

	res, privArt := callToolJSON[mcpserver.ArtifactView](t, aliceMCP, "publish_artifact", map[string]any{
		"title":        "Private Doc",
		"content_type": "text/markdown",
		"visibility":   "private",
		"content":      "Secret notes",
	})
	if res.IsError {
		t.Fatalf("publish private doc failed: %+v", res.Content)
	}

	// Anonymous user can GET comments on public artifact, but POST returns 401.
	anonGet, err := http.Get(env.baseURL + "/api/artifacts/" + pubArt.ID + "/comments")
	if err != nil {
		t.Fatal(err)
	}
	anonGet.Body.Close()
	if anonGet.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for anonymous GET comments on public artifact, got %d", anonGet.StatusCode)
	}
	anonPostReq, _ := http.NewRequest(http.MethodPost, env.baseURL+"/api/artifacts/"+pubArt.ID+"/comments", strings.NewReader(`{"anchor_type":"general","body":"hi"}`))
	anonPostReq.Header.Set("Origin", env.baseURL)
	anonPostResp, err := http.DefaultClient.Do(anonPostReq)
	if err != nil {
		t.Fatal(err)
	}
	anonPostResp.Body.Close()
	if anonPostResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for anonymous POST comment, got %d", anonPostResp.StatusCode)
	}

	// Bob logs in via browser and obtains CSRF token from viewer page.
	bobBrowser := env.newBrowserClient(t)
	env.loginBrowser(t, bobBrowser, "bob", "bob-strong-password-1234")

	vResp, err := bobBrowser.Get(env.baseURL + "/v/" + pubArt.ID)
	if err != nil {
		t.Fatal(err)
	}
	vBody, _ := io.ReadAll(vResp.Body)
	vResp.Body.Close()
	bobCSRF := extractViewerCSRF(t, string(vBody))

	// Bob cannot view or comment on Alice's private artifact (uniform 404).
	privReq, _ := http.NewRequest(http.MethodPost, env.baseURL+"/api/artifacts/"+privArt.ID+"/comments", strings.NewReader(`{"anchor_type":"general","body":"sneak"}`))
	privReq.Header.Set("Origin", env.baseURL)
	privReq.Header.Set("X-CSRF-Token", bobCSRF)
	privResp, err := bobBrowser.Do(privReq)
	if err != nil {
		t.Fatal(err)
	}
	privResp.Body.Close()
	if privResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when bob comments on alice private artifact, got %d", privResp.StatusCode)
	}

	// Bob creates a text-anchored comment thread on Alice's public artifact (v1).
	createPayload := map[string]any{
		"anchor_type": "text",
		"anchor_data": map[string]any{
			"quote":  "needs careful review",
			"prefix": "This section",
			"suffix": "before launch.",
		},
		"body": "Should we clarify the rollout criteria here?",
	}
	rawCreate, _ := json.Marshal(createPayload)
	cReq, _ := http.NewRequest(http.MethodPost, env.baseURL+"/api/artifacts/"+pubArt.ID+"/comments", bytes.NewReader(rawCreate))
	cReq.Header.Set("Origin", env.baseURL)
	cReq.Header.Set("X-CSRF-Token", bobCSRF)
	cResp, err := bobBrowser.Do(cReq)
	if err != nil {
		t.Fatal(err)
	}
	var createdThread store.CommentThread
	if err := json.NewDecoder(cResp.Body).Decode(&createdThread); err != nil {
		t.Fatal(err)
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusCreated || len(createdThread.Comments) != 1 {
		t.Fatalf("expected 201 with 1 root comment, got %d %+v", cResp.StatusCode, createdThread)
	}
	rootCommentID := createdThread.Comments[0].ID

	// Alice replies via MCP to Bob's root comment.
	res, aliceReply := callToolJSON[mcpserver.ReplyCommentOutput](t, aliceMCP, "reply_comment", map[string]any{
		"artifact_id":       pubArt.ID,
		"thread_id":         createdThread.ID,
		"parent_comment_id": rootCommentID,
		"body":              "Good point! I will add explicit rollout metrics in v2.",
	})
	if res.IsError || aliceReply.Comment.ParentCommentID == nil || *aliceReply.Comment.ParentCommentID != rootCommentID {
		t.Fatalf("MCP reply_comment failed: %+v %+v", res.Content, aliceReply)
	}

	// Bob posts a nested reply to Alice's reply via Web API (depth 2!).
	nestedPayload, _ := json.Marshal(map[string]any{
		"parent_comment_id": aliceReply.Comment.ID,
		"body":              "Sounds great, thanks!",
	})
	rReq, _ := http.NewRequest(http.MethodPost, env.baseURL+"/api/artifacts/"+pubArt.ID+"/threads/"+createdThread.ID+"/replies", bytes.NewReader(nestedPayload))
	rReq.Header.Set("Origin", env.baseURL)
	rReq.Header.Set("X-CSRF-Token", bobCSRF)
	rResp, err := bobBrowser.Do(rReq)
	if err != nil {
		t.Fatal(err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for nested web reply, got %d", rResp.StatusCode)
	}

	// Alice updates the artifact -> version bumps from v1 to v2.
	res, v2Art := callToolJSON[mcpserver.ArtifactView](t, aliceMCP, "update_artifact", map[string]any{
		"id":      pubArt.ID,
		"content": "# Intro\n\nRollout criteria: 99.9% success rate across 24h.",
	})
	if res.IsError || v2Art.Version != 2 {
		t.Fatalf("update_artifact to v2 failed: %+v %+v", res.Content, v2Art)
	}

	// Existing thread stays anchored to v1 until manually migrated via MCP.
	res, listed := callToolJSON[mcpserver.ListCommentsOutput](t, aliceMCP, "list_comments", map[string]any{
		"artifact_id": pubArt.ID,
	})
	if res.IsError || listed.CurrentVersion != 2 || len(listed.Threads) != 1 {
		t.Fatalf("list_comments failed: %+v %+v", res.Content, listed)
	}
	if listed.Threads[0].ArtifactVersion != 1 || len(listed.Threads[0].Comments) != 3 {
		t.Fatalf("expected thread still on v1 with 3 comments, got v%d len=%d", listed.Threads[0].ArtifactVersion, len(listed.Threads[0].Comments))
	}

	// Non-owner Bob CANNOT migrate Alice's threads via MCP.
	bobMigRes, _ := callToolJSON[mcpserver.MigrateCommentsOutput](t, bobMCP, "migrate_comments", map[string]any{
		"artifact_id": pubArt.ID,
		"migrations": []map[string]any{
			{"thread_id": createdThread.ID},
		},
	})
	if !bobMigRes.IsError {
		t.Fatalf("expected non-owner migrate_comments to fail")
	}

	// Owner Alice manually migrates the thread to v2 with an updated quote anchor.
	res, migrated := callToolJSON[mcpserver.MigrateCommentsOutput](t, aliceMCP, "migrate_comments", map[string]any{
		"artifact_id": pubArt.ID,
		"migrations": []map[string]any{
			{
				"thread_id":   createdThread.ID,
				"anchor_type": "text",
				"anchor_data": map[string]any{
					"quote": "Rollout criteria: 99.9% success rate across 24h.",
				},
			},
		},
	})
	if res.IsError || migrated.MigratedCount != 1 || len(migrated.Threads) != 1 {
		t.Fatalf("migrate_comments failed: %+v %+v", res.Content, migrated)
	}
	mt := migrated.Threads[0]
	if mt.ArtifactVersion != 2 || mt.OriginalVersion != 1 || len(mt.Comments) != 3 {
		t.Fatalf("unexpected migrated thread state: %+v", mt)
	}
	if mt.AnchorData.Quote != "Rollout criteria: 99.9% success rate across 24h." {
		t.Fatalf("expected updated quote after migration, got %q", mt.AnchorData.Quote)
	}

	// Alice resolves the thread via MCP.
	res, resolved := callToolJSON[mcpserver.CommentThreadView](t, aliceMCP, "resolve_comment_thread", map[string]any{
		"artifact_id": pubArt.ID,
		"thread_id":   createdThread.ID,
		"resolved":    true,
	})
	if res.IsError || resolved.Status != store.ThreadStatusResolved {
		t.Fatalf("resolve_comment_thread failed: %+v %+v", res.Content, resolved)
	}
}
