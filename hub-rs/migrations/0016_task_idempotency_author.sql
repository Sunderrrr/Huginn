-- 0016 — scope task idempotency keys to the VM and the author.
--
-- Inverse migration:
--   DROP INDEX IF EXISTS public.uq_tasks_vm_idempotency;
--   CREATE UNIQUE INDEX uq_tasks_vm_idempotency ON public.tasks
--       USING btree (vm_id, idempotency_key)
--       WHERE idempotency_key IS NOT NULL;

DROP INDEX IF EXISTS public.uq_tasks_vm_idempotency;

CREATE UNIQUE INDEX IF NOT EXISTS uq_tasks_vm_idempotency
    ON public.tasks USING btree (vm_id, created_by, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
