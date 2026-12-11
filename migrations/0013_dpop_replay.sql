-- DPoP proof identifiers are reserved until the proof can no longer pass the
-- freshness check. Rows are disposable and safe to prune after expiry.
CREATE TABLE dpop_proof_replay (
    proof_id text PRIMARY KEY CHECK (proof_id <> ''),
    expires_at timestamptz NOT NULL
);

CREATE INDEX dpop_proof_replay_expires_at_idx ON dpop_proof_replay (expires_at);
