-- 0018 — audit_log is append-only at the database layer.
--
-- The hash chain detects rewriting after the fact. These triggers reject direct
-- UPDATE, DELETE and TRUNCATE attempts before they happen. The database owner
-- can still disable them with ALTER TABLE ... DISABLE TRIGGER; see
-- docs/security.md.
--
-- Inverse migration:
--   DROP TRIGGER IF EXISTS audit_log_no_update_delete ON public.audit_log;
--   DROP TRIGGER IF EXISTS audit_log_no_truncate ON public.audit_log;
--   DROP FUNCTION IF EXISTS public.audit_log_forbid_mutation();

CREATE OR REPLACE FUNCTION public.audit_log_forbid_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % is not allowed', TG_OP
        USING ERRCODE = '23001';
END;
$$;

DROP TRIGGER IF EXISTS audit_log_no_update_delete ON public.audit_log;
CREATE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON public.audit_log
    FOR EACH ROW EXECUTE FUNCTION public.audit_log_forbid_mutation();

DROP TRIGGER IF EXISTS audit_log_no_truncate ON public.audit_log;
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON public.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION public.audit_log_forbid_mutation();
