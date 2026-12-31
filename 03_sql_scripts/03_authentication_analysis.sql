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
	
-- Identify source accounts meeting or exceeding
-- an exploratory threshold of 200 authentication
-- failures for further security review.

SELECT
	source_user,
	COUNT(*) as failed_attempts
FROM authentication_logs
WHERE result = 'Fail'
GROUP BY source_user
HAVING COUNT(*) >= 200
ORDER BY failed_attempts DESC;

-- Calculate combined authentication failures
-- among accounts meeting the investigation threshold.

SELECT SUM(failed_attempts) AS total_failures
FROM (
    SELECT
        source_user,
        COUNT(*) AS failed_attempts
    FROM authentication_logs
    WHERE result = 'Fail'
    GROUP BY source_user
    HAVING COUNT(*) >= 200
) AS qualifying_accounts;

-- Calculate account-level authentication failure rates
-- to support risk-based investigation prioritization.

SELECT
	source_user,
	COUNT(*) AS total_events,

	COUNT(*) FILTER (
		WHERE result = 'Success'
	) AS successful_events,

	COUNT(*) FILTER (
		WHERE result = 'Fail'
	) AS failed_events,

	ROUND(
		COUNT(*) FILTER (
			WHERE result = 'Fail'
		) * 100.0 / COUNT(*),
		2) AS failure_rate 

	FROM authentication_logs
	GROUP BY source_user
	HAVING COUNT(*) FILTER (
		WHERE result = 'Fail'
	) >= 200
	ORDER BY failure_rate DESC;

-- Investigate the distribution of failed authentication
-- events across source computers for U22@DOM1.

SELECT
	source_computer,
	COUNT(*) AS failed_attempts
FROM authentication_logs
WHERE source_user = 'U22@DOM1'
AND result = 'Fail'
GROUP BY source_computer;

-- Investigate destination computers associated
-- with failed authentication events for U22@DOM1.

SELECT
	destination_computer,
	COUNT(*) AS failed_attempts
FROM authentication_logs
WHERE source_user = 'U22@DOM1'
AND result = 'Fail'
GROUP BY destination_computer
ORDER BY failed_attempts DESC;

-- Analyze failed authentication activity in five-minute
-- intervals to identify unusual concentrations of failures.

SELECT
	event_time / 300 AS time_window,
	COUNT(*) AS failed_attempts
FROM authentication_logs
WHERE source_user = 'U22@DOM1'
AND result = 'Fail'
GROUP BY event_time / 300 
ORDER BY failed_attempts DESC;

-- Classify source accounts by authentication failure
-- volume to prioritize further security investigations.

SELECT
	source_user,
	COUNT(*) AS failed_attempts,
	CASE 
		WHEN COUNT(*) >= 1000 THEN 'Critical'
		WHEN COUNT(*) >= 500 THEN 'High'
		WHEN COUNT(*) >= 200 THEN 'Medium'
		WHEN COUNT(*) >= 100 THEN 'Low'
	END AS investigation_priority 
FROM authentication_logs
WHERE result = 'Fail'
GROUP BY source_user
HAVING COUNT(*) >= 100
ORDER BY failed_attempts DESC;