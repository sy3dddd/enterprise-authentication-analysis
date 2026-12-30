/*
Project: Enterprise Authentication Log Analysis
Phase: Authentication Success and Failure Analysis
Data Source: Los Alamos National Laboratory
Database: PostgreSQL

Objective:
Analyze authentication outcomes, establish baseline
failure rates, and identify unusual authentication
patterns requiring further investigation.
*/

-- Calculate the distribution of authentication
-- outcomes across the sampled dataset.

SELECT
	result,
	COUNT(*) AS event_count
FROM authentication_logs
GROUP BY result
ORDER BY event_count DESC;

-- Calculate overall authentication success and
-- failure rates to establish a security baseline.

SELECT
	COUNT(*) AS total_events,
	COUNT(*) FILTER (
		WHERE result = 'Success'
	) AS successful_events,
	
	COUNT(*) FILTER (
		WHERE result = 'Fail'
	) AS failed_events,

	ROUND(
		COUNT(*) FILTER (
			WHERE result = 'Success'
		) * 100.0 / COUNT(*),
		2 
	) AS success_rate,

	ROUND(
		COUNT(*) FILTER (
			WHERE result = 'Fail'
		) * 100.0 / COUNT(*),
		2 
	) AS failure_rate
FROM authentication_logs;

-- Identify the ten source accounts associated
-- with the highest authentication failure counts.

SELECT
	source_user,
	COUNT(*) AS failed_attempts
FROM authentication_logs
WHERE result = 'Fail'
GROUP BY source_user
ORDER BY failed_attempts DESC
LIMIT 10;
	
	