CREATE TABLE IF NOT EXISTS artifact_comment_threads (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    artifact_id      TEXT NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
    artifact_version INT NOT NULL CHECK (artifact_version >= 1),
    original_version INT NOT NULL CHECK (original_version >= 1),
    anchor_type      TEXT NOT NULL CHECK (anchor_type IN ('general', 'text', 'region')),
    anchor_data      JSONB NOT NULL DEFAULT '{}'::jsonb,
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    created_by       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    resolved_by      UUID REFERENCES users(id) ON DELETE SET NULL,
    resolved_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_comment_threads_artifact_version
    ON artifact_comment_threads (artifact_id, artifact_version, created_at ASC);

CREATE TABLE IF NOT EXISTS artifact_comments (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    thread_id         UUID NOT NULL REFERENCES artifact_comment_threads(id) ON DELETE CASCADE,
    parent_comment_id UUID REFERENCES artifact_comments(id) ON DELETE CASCADE,
    author_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body              TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_comments_thread_created
    ON artifact_comments (thread_id, created_at ASC);
