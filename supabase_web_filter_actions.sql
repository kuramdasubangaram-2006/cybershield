-- Run once in the Supabase SQL Editor before deploying Allow/Warning/Block policies.
-- Existing policies default to Block to preserve their current behavior.

ALTER TABLE public.endpoint_domain_policies
    ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'block';

DO $$
BEGIN
    ALTER TABLE public.endpoint_domain_policies
        ADD CONSTRAINT endpoint_domain_policies_action_check
        CHECK (action IN ('allow', 'warning', 'block'));
EXCEPTION WHEN duplicate_object THEN
    NULL;
END $$;
