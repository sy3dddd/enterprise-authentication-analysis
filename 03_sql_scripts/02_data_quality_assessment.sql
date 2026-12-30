/*
Project: Enterprise Authentication Log Analysis
Phase: Data Quality Assessment
Data Source: Los Alamos National Laboratory
Database: PostgreSQL

Objective:
Evaluate the completeness, scope, and consistency
of one million enterprise authentication events
before conducting security investigations.
*/
-- 2. Establish authentication dataset scope
-- and unique entity counts

SELECT
	COUNT(*) AS total_events,
	COUNT(DISTINCT source_user) AS unique_source_users,
	COUNT (DISTINCT destination_user) AS unique_destination_users,
	COUNT (DISTINCT source_computer) AS unique_source_computers,
	COUNT (DISTINCT destination_computer) AS unique_destination_computers,
	MIN(event_time) AS earliest_event,
	MAX(event_time) AS latest_event
FROM authentication_logs;

-- 3. Assess missing and unavailable authentication data
-- using source-defined placeholder values

SELECT
	COUNT(*) AS total_events,
	COUNT(*) FILTER (
			WHERE source_user = '?'
	) AS missing_source_users,
	COUNT(*) FILTER (
			WHERE destination_user = '?'
	) AS missing_destination_users,
	COUNT(*) FILTER (
			WHERE authentication_type = '?'
	) AS missing_authentication_types,
	COUNT(*) FILTER (
			WHERE logon_type = '?'
	) AS missing_logon_types,
	COUNT(*) FILTER (
			WHERE authentication_orientation = '?'
	) AS missing_orientations,
	COUNT(*) FILTER (
			WHERE result = '?'
	) AS missing_results
FROM authentication_logs;

-- 4. Calculate missing authentication and logon
-- type percentages for data quality reporting

SELECT
	COUNT(*) AS total_events,
	COUNT(*) FILTER (
			WHERE authentication_type = '?'
	) AS missing_auth_types,

	ROUND(
		COUNT(*) FILTER (
			WHERE authentication_type = '?'
		) * 100.0 / COUNT(*),
		2
	) AS missing_auth_pct,

	COUNT(*) FILTER (
			WHERE logon_type = '?'
	) AS missing_logon_types,

	ROUND(
		COUNT(*) FILTER (
			WHERE logon_type = '?'
		) * 100.0 / COUNT(*),
		2
	) AS missing_logon_pct

FROM authentication_logs;

-- Assess overlapping missing authentication and logon
-- information to determine overall event completeness.

SELECT
	COUNT(*) AS total_events,
	COUNT(*) FILTER (
		WHERE authentication_type = '?'
		AND logon_type = '?'
	) AS missing_both,

	COUNT(*) FILTER (
		WHERE authentication_type = '?'
		OR logon_type = '?'
	) AS missing_either,

	COUNT(*) FILTER (
		WHERE authentication_type <> '?'
		AND logon_type <> '?'
	) AS complete_records,

	ROUND(
		COUNT(*) FILTER (
			WHERE authentication_type = '?'
			OR logon_type = '?'
		) * 100.0 / COUNT(*),
		2
	) AS incomplete_pct,

	ROUND(
		COUNT(*) FILTER (
			WHERE authentication_type <> '?'
			AND logon_type <> '?'
		) * 100.0 / COUNT(*),
		2
	) AS complete_pct
FROM authentication_logs;
		