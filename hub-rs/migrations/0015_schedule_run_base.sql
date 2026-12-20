-- 0015 — scheduled commands: remember when a schedule was re-enabled or its
-- cron expression changed so its next run is computed from that moment instead
-- of an old last_run_at. Existing rows keep NULL, which preserves the previous
-- last_run_at/created_at behavior.
--
-- Inverse migration:
--   ALTER TABLE public.scheduled_commands
--       DROP COLUMN IF EXISTS run_base_at;

ALTER TABLE public.scheduled_commands
    ADD COLUMN IF NOT EXISTS run_base_at timestamptz;
