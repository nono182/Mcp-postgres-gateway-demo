-- Demo schema. Run as the database owner AFTER scripts/roles.sql.
-- Two application roles:
--   mcp_app      : used by the MCP server. Reads business tables, can only INSERT
--                  into audit_log and pending_actions. No UPDATE / DELETE anywhere.
--   mcp_approver : used by the approval CLI (a human). Applies approved changes.

CREATE TABLE customers (
    id          serial PRIMARY KEY,
    name        text NOT NULL,
    email       text NOT NULL,
    country     text,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE orders (
    id           serial PRIMARY KEY,
    customer_id  integer NOT NULL REFERENCES customers(id),
    status       text NOT NULL CHECK (status IN
                 ('pending', 'paid', 'shipped', 'delivered', 'cancelled', 'refunded')),
    total_cents  integer NOT NULL CHECK (total_cents >= 0),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz
);
CREATE INDEX orders_customer_idx ON orders (customer_id);
CREATE INDEX orders_status_idx ON orders (status);

-- Change requests made through MCP. Nothing is applied until a human approves.
CREATE TABLE pending_actions (
    id              bigserial PRIMARY KEY,
    kind            text NOT NULL CHECK (kind IN ('order_status')),
    target_id       integer NOT NULL,
    payload         jsonb NOT NULL,
    reason          text NOT NULL,
    requested_by    text NOT NULL,          -- token subject
    requested_client text,                  -- OAuth client
    status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'failed')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL DEFAULT now() + interval '72 hours',
    decided_by      text,
    decided_at      timestamptz,
    decision_note   text
);
CREATE INDEX pending_actions_requester_idx ON pending_actions (requested_by);
-- At most one open request per order, even under concurrent calls.
CREATE UNIQUE INDEX pending_actions_one_open ON pending_actions (kind, target_id)
    WHERE status = 'pending';

-- Append-only audit trail of every tool call and every decision.
CREATE TABLE audit_log (
    id         bigserial PRIMARY KEY,
    at         timestamptz NOT NULL DEFAULT now(),
    actor      text NOT NULL,
    client_id  text,
    action     text NOT NULL,
    args       jsonb NOT NULL DEFAULT '{}'::jsonb,
    outcome    text NOT NULL CHECK (outcome IN ('ok', 'denied', 'invalid', 'error')),
    detail     text
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON customers, orders, pending_actions TO mcp_app;
GRANT INSERT ON audit_log, pending_actions TO mcp_app;
GRANT USAGE ON SEQUENCE audit_log_id_seq, pending_actions_id_seq TO mcp_app;

GRANT SELECT ON customers, orders, pending_actions, audit_log TO mcp_approver;
GRANT UPDATE (status, updated_at) ON orders TO mcp_approver;
GRANT UPDATE (status, decided_by, decided_at, decision_note) ON pending_actions TO mcp_approver;
GRANT INSERT ON audit_log TO mcp_approver;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO mcp_approver;
