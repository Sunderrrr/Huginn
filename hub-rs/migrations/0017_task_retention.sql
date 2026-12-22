-- 0017 — task output retention and finished task row deletion.
--
-- Finished tasks keep their output for a retention window, then the content is
-- wiped and the task is marked `output_deleted`. Finished rows are deleted
-- after a longer window. The settings row stores when the first cleanup
-- window started and when cleanup last ran.
--
-- The partial indexes cover the terminal-row selection used by cleanup. The
-- output-pending index only includes rows that still have output to clear
-- (regular output or browser steps), so output-less finished tasks never enter
-- it.
--
-- Inverse migration:
--   DROP INDEX IF EXISTS public.ix_tasks_output_pending_finished_at;
--   DROP INDEX IF EXISTS public.ix_tasks_terminal_finished_at;
--   ALTER TABLE public.settings
--       DROP COLUMN IF EXISTS task_retention_last_cleanup_at,
--       DROP COLUMN IF EXISTS task_retention_first_start_at;
--   ALTER TABLE public.tasks DROP COLUMN IF EXISTS output_deleted;

ALTER TABLE public.tasks
    ADD COLUMN IF NOT EXISTS output_deleted boolean NOT NULL DEFAULT false;

ALTER TABLE public.settings
    ADD COLUMN IF NOT EXISTS task_retention_first_start_at timestamptz,
    ADD COLUMN IF NOT EXISTS task_retention_last_cleanup_at timestamptz;

CREATE INDEX IF NOT EXISTS ix_tasks_terminal_finished_at
    ON public.tasks USING btree (finished_at)
    WHERE status IN (
        'succeeded'::task_status,
        'failed'::task_status,
        'timeout'::task_status,
        'dead_letter'::task_status,
        'cancelled'::task_status
    );

CREATE INDEX IF NOT EXISTS ix_tasks_output_pending_finished_at
    ON public.tasks USING btree (finished_at)
    WHERE output_deleted = false
      AND status IN (
          'succeeded'::task_status,
          'failed'::task_status,
          'timeout'::task_status,
          'dead_letter'::task_status,
          'cancelled'::task_status
      )
      AND (stdout IS NOT NULL OR stderr IS NOT NULL OR payload ? 'steps');
