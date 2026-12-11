-- Run in Supabase SQL Editor before deploying multi-platform endpoint agents.
-- Existing Windows devices retain the Windows platform default.
ALTER TABLE public.endpoint_agents
    ADD COLUMN IF NOT EXISTS platform TEXT NOT NULL DEFAULT 'windows';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'endpoint_agents_platform_check'
          AND conrelid = 'public.endpoint_agents'::regclass
    ) THEN
        ALTER TABLE public.endpoint_agents
            ADD CONSTRAINT endpoint_agents_platform_check
            CHECK (platform IN ('windows', 'linux', 'macos'));
    END IF;
END $$;
