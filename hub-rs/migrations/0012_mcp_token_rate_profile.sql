-- 0012 — per-token execution rate profile.
--
-- Every MCP token carries a rate profile (`human`, `agent` or `batch`) that
-- selects its own token-bucket budgets for actions, browser runs and commands.
-- Existing tokens default to `agent`.
--
-- Inverse migration:
--   ALTER TABLE public.mcp_tokens
--       DROP CONSTRAINT IF EXISTS mcp_tokens_rate_profile_check,
--       DROP COLUMN IF EXISTS rate_profile;

ALTER TABLE public.mcp_tokens
    ADD COLUMN IF NOT EXISTS rate_profile CHARACTER VARYING(16) NOT NULL DEFAULT 'agent';

ALTER TABLE public.mcp_tokens
    DROP CONSTRAINT IF EXISTS mcp_tokens_rate_profile_check;

ALTER TABLE public.mcp_tokens
    ADD CONSTRAINT mcp_tokens_rate_profile_check
    CHECK (rate_profile IN ('human', 'agent', 'batch'));
