-- Run in Supabase SQL Editor before deploying Incident Case Tracking.
-- Case notes are tied to a source event and are deleted when that event expires.
CREATE TABLE IF NOT EXISTS public.endpoint_investigation_cases (
    event_id BIGINT PRIMARY KEY REFERENCES public.endpoint_events(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'investigating', 'resolved')),
    analyst_notes TEXT NOT NULL DEFAULT '',
    updated_by BIGINT REFERENCES public.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.endpoint_investigation_cases ENABLE ROW LEVEL SECURITY;
