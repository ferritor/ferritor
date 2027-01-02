-- Dynamic credentials' leases: one row per login a server created (or was
-- about to create) on a target database, so every server knows what to
-- revoke and when. Never a password. The row is written before the login
-- exists and deleted once it's gone; the history is in the audit log.
--
-- A new table: nothing existing is locked, and older servers never look at
-- it (they neither issue nor revoke: finish the upgrade before relying on
-- either).
CREATE TABLE leases (
    -- The lease id clients see; the login's name is derived from it.
    id              UUID PRIMARY KEY DEFAULT uuidv7(),
    -- The role's path (ferritor_core::path::SecretPath), what the policy
    -- granted `issue` on. Not a reference to `paths`: nothing is stored
    -- there.
    path            TEXT COLLATE "C" NOT NULL CHECK (
                        length(path) <= 512
                        AND path ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
                        AND path !~ '(^|/)\.\.?(/|$)'
                    ),
    -- The connection's name in the servers' config: which target to revoke
    -- it on.
    connection      TEXT COLLATE "C" NOT NULL,
    -- Where that connection pointed when the login was made: not finding the
    -- login proves it's gone only there.
    host            TEXT COLLATE "C" NOT NULL,
    port            INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    database        TEXT COLLATE "C" NOT NULL,
    -- Who it was issued to; NULL in dev mode, which has no identities.
    identity        TEXT COLLATE "C",
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Revoked from then on: moved on by a renewal, brought forward by a
    -- revocation.
    expires_at      TIMESTAMPTZ NOT NULL,
    -- As far as renewals can move it.
    max_expires_at  TIMESTAMPTZ NOT NULL CHECK (max_expires_at >= created_at),
    -- When a server next tries to revoke it: expires_at while it's live,
    -- then a backoff after every failed attempt.
    next_attempt    TIMESTAMPTZ NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)
);
-- A role's leases, for its limit and for listing (by path, then age).
CREATE INDEX leases_path ON leases (path, id);
-- What's due.
CREATE INDEX leases_next_attempt ON leases (next_attempt);
