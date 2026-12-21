-- 0019 — local execution-mode ceiling reported by each worker heartbeat.
--
-- The worker keeps its own maximal allowed exec mode in worker.json and now
-- reports it in every heartbeat. The hub stores the last valid report so the
-- dashboard can show the requested mode, the local limit and the stricter
-- effective mode. This value is informational only (never used to authorize);
-- an older worker reports nothing and leaves it NULL.
--
-- Inverse migration:
--   ALTER TABLE public.vms DROP COLUMN IF EXISTS max_exec_mode;

ALTER TABLE public.vms
    ADD COLUMN IF NOT EXISTS max_exec_mode exec_mode;

COMMENT ON COLUMN public.vms.max_exec_mode IS
    'Local max exec mode reported by the worker heartbeat (NULL = not reported)';
