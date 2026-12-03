-- Run this once in the CyberShield Supabase SQL Editor.
-- Every five minutes, remove scan reports/history and Windows endpoint event
-- records (including event-based alerts) once they are older than 24 hours.
-- Admin audit activity is retained separately.

CREATE EXTENSION IF NOT EXISTS pg_cron;

SELECT cron.unschedule(jobid)
FROM cron.job
WHERE jobname IN (
    'cybershield-security-history-retention',
    'cybershield-user-scan-retention',
    'cybershield-cron-history-cleanup'
);

SELECT cron.schedule(
    'cybershield-security-history-retention',
    '*/5 * * * *',
    $job$
        DELETE FROM public.endpoint_events
        WHERE created_at < NOW() - INTERVAL '24 hours';

        DELETE FROM public.scans
        WHERE created_at < NOW() - INTERVAL '24 hours';
    $job$
);

-- Keep scheduler run history bounded as well.
SELECT cron.schedule(
    'cybershield-cron-history-cleanup',
    '0 0 * * *',
    $job$
        DELETE FROM cron.job_run_details
        WHERE end_time < NOW() - INTERVAL '7 days';
    $job$
);
