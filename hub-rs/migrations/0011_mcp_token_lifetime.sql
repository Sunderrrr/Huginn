-- 0011 — MCP token lifetime and credential epochs.
--
-- MCP tokens used to live forever and survived a password change, an MFA
-- reset, a passkey removal or an account deactivation. A token now carries the
-- account's `credential_epoch` and an expiry (90 days at most, configurable at
-- creation); the resolver checks both in the same query as the token and its
-- owner. Bumping `credential_epoch` (password change/reset, MFA reset, passkey
-- removal, deactivation) invalidates every token issued before it without
-- touching the token rows.
--
-- Existing tokens expire 90 days after this migration and start at epoch 0,
-- matching existing users.
--
-- Inverse migration:
--   ALTER TABLE public.mcp_tokens
--       DROP COLUMN IF EXISTS expires_at,
--       DROP COLUMN IF EXISTS credential_epoch;
--   ALTER TABLE public.users
--       DROP COLUMN IF EXISTS credential_epoch;

ALTER TABLE public.users
    ADD COLUMN IF NOT EXISTS credential_epoch BIGINT NOT NULL DEFAULT 0;

ALTER TABLE public.mcp_tokens
    ADD COLUMN IF NOT EXISTS credential_epoch BIGINT NOT NULL DEFAULT 0;

ALTER TABLE public.mcp_tokens
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

UPDATE public.mcp_tokens
    SET expires_at = now() + interval '90 days'
    WHERE expires_at IS NULL;

ALTER TABLE public.mcp_tokens
    ALTER COLUMN expires_at SET NOT NULL;
