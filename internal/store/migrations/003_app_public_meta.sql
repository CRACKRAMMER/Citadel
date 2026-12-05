-- Add public portal display metadata, visibility toggle, and explicit sort ordering to citadel.apps.
ALTER TABLE citadel.apps
    ADD COLUMN IF NOT EXISTS public_visible boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS public_sort_order integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS public_meta jsonb NOT NULL DEFAULT '{}'::jsonb;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'citadel_apps_public_meta_is_object'
          AND conrelid = 'citadel.apps'::regclass
    ) THEN
        ALTER TABLE citadel.apps
            ADD CONSTRAINT citadel_apps_public_meta_is_object
            CHECK (jsonb_typeof(public_meta) = 'object');
    END IF;
END
$$;
