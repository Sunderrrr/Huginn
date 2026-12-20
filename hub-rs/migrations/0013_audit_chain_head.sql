-- 0013 — audit chain: per-row hash version and persisted chain head.
--
-- Rows written before this migration keep hash version 1 (the original
-- field set). New rows use hash version 2, which also commits to `ts` and
-- `hash_version`. `audit_chain_head` is a single row holding the expected
-- chain state so deleting a row (including the newest or every row) is
-- detectable.
--
-- Inverse migration:
--   DROP TABLE IF EXISTS public.audit_chain_head;
--   ALTER TABLE public.audit_log DROP COLUMN IF EXISTS hash_version;

ALTER TABLE public.audit_log
    ADD COLUMN IF NOT EXISTS hash_version SMALLINT NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS public.audit_chain_head (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    row_count BIGINT NOT NULL,
    last_id BIGINT NOT NULL,
    last_hash CHARACTER VARYING(64) NOT NULL,
    legacy_last_id BIGINT NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

INSERT INTO public.audit_chain_head
    (id, row_count, last_id, last_hash, legacy_last_id, updated_at)
SELECT
    1,
    count(*),
    COALESCE(max(id), 0),
    COALESCE(
        (SELECT row_hash::text FROM public.audit_log ORDER BY id DESC LIMIT 1),
        '0000000000000000000000000000000000000000000000000000000000000000'
    ),
    COALESCE(max(id), 0),
    now()
FROM public.audit_log
ON CONFLICT (id) DO NOTHING;
