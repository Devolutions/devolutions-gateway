CREATE TABLE outbox_events (
    message_id TEXT NOT NULL PRIMARY KEY,
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 7),
    payload BLOB NOT NULL,
    priority INTEGER NOT NULL CHECK (priority BETWEEN 0 AND 3),
    created_at_ms INTEGER NOT NULL,
    last_sent_at_ms INTEGER NULL,
    payload_bytes INTEGER NOT NULL CHECK (payload_bytes >= 0)
);

CREATE INDEX outbox_events_delivery
ON outbox_events(priority DESC, created_at_ms, message_id);

CREATE TABLE metadata (
    key TEXT NOT NULL PRIMARY KEY,
    value BLOB NOT NULL
);

CREATE TABLE task_attempts (
    attempt_id TEXT NOT NULL PRIMARY KEY,
    kind INTEGER NOT NULL CHECK (kind BETWEEN 1 AND 3),
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    state TEXT NOT NULL CHECK (state IN ('running', 'completed')),
    result_payload BLOB NULL,
    updated_at_ms INTEGER NOT NULL
);
