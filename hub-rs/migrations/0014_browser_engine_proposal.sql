-- 0014 — browser engine proposals: a release check records a candidate instead
-- of re-pinning the fleet. An admin approves or dismisses it explicitly;
-- dismissed content is remembered so it is not proposed again.
--
-- Inverse migration:
--   ALTER TABLE public.settings
--       DROP COLUMN IF EXISTS browser_engine_proposal_version,
--       DROP COLUMN IF EXISTS browser_engine_proposal_sha256_amd64,
--       DROP COLUMN IF EXISTS browser_engine_proposal_sha256_arm64,
--       DROP COLUMN IF EXISTS browser_engine_proposal_at,
--       DROP COLUMN IF EXISTS browser_engine_proposal_digest_changed,
--       DROP COLUMN IF EXISTS browser_engine_dismissed_version,
--       DROP COLUMN IF EXISTS browser_engine_dismissed_sha256_amd64,
--       DROP COLUMN IF EXISTS browser_engine_dismissed_sha256_arm64;

ALTER TABLE public.settings
    ADD COLUMN IF NOT EXISTS browser_engine_proposal_version text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS browser_engine_proposal_sha256_amd64 text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS browser_engine_proposal_sha256_arm64 text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS browser_engine_proposal_at timestamptz,
    ADD COLUMN IF NOT EXISTS browser_engine_proposal_digest_changed boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS browser_engine_dismissed_version text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS browser_engine_dismissed_sha256_amd64 text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS browser_engine_dismissed_sha256_arm64 text NOT NULL DEFAULT '';
