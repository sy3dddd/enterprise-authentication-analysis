/*
Project: Enterprise Authentication Log Analysis
Phase: Red Team Event Correlation
Data Source: Los Alamos National Laboratory
Database: PostgreSQL

Objective:
Evaluate authentication activity against documented
red team events to identify matching records,
assess dataset coverage, and evaluate potential
security monitoring limitations.
*/

SELECT *
FROM redteam_events
LIMIT 5;

SELECT
    MIN(event_time) AS earliest_event,
    MAX(event_time) AS latest_event,
    ROUND(
        (MAX(event_time) - MIN(event_time))
        / 3600.0, 2
    ) AS hours_covered
FROM authentication_logs;

SELECT COUNT(*) AS total_redteam_events
FROM redteam_events;

-- Validate imported red team records and establish
-- temporal coverage for authentication correlation.

SELECT
    COUNT(*) AS total_redteam_events,
    MIN(event_time) AS earliest_redteam_event,
    MAX(event_time) AS latest_redteam_event
FROM redteam_events;

-- Evaluate documented red team activity within
-- the proposed additional authentication sample.

SELECT
    COUNT(*) AS redteam_events_in_window,
    MIN(event_time) AS earliest_event,
    MAX(event_time) AS latest_event
FROM redteam_events
WHERE event_time >= 150000
AND event_time < 160000;