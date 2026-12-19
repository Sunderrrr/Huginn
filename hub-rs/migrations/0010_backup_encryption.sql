-- 0010 — backup encryption settings (age recipient + explicit unencrypted opt-in).
--
-- Additive ALTERs only: the Python hub's Alembic head keeps working and a
-- database migrated by either hub stays valid for the other.
--
-- backup_age_recipient      age public key ("age1…") the dump is encrypted to
--                           before upload; empty = encryption not configured.
-- backup_allow_unencrypted  allow storing the gzip dump in the clear when no
--                           recipient is configured (off by default).
--
-- Inverse migration:
--   ALTER TABLE public.settings
--       DROP COLUMN IF EXISTS backup_age_recipient,
--       DROP COLUMN IF EXISTS backup_allow_unencrypted;

ALTER TABLE public.settings
    ADD COLUMN IF NOT EXISTS backup_age_recipient text DEFAULT '' NOT NULL,
    ADD COLUMN IF NOT EXISTS backup_allow_unencrypted boolean DEFAULT false NOT NULL;
