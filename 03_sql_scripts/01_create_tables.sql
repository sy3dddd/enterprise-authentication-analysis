/*
Project: Enterprise Authentication Log Analysis
Data Source: Los Alamos National Laboratory
Database: PostgreSQL

Script: 01_create_tables.sql

Purpose:
Establish staging tables for the ingestion and
analysis of enterprise authentication records.

Source DOI: 10.17021/1179829
*/

-- Raw authentication event staging table

CREATE TABLE authentication_logs (
    event_time BIGINT,
    source_user TEXT,
    destination_user TEXT,
    source_computer TEXT,
    destination_computer TEXT,
    authentication_type TEXT,
    logon_type TEXT,
    authentication_orientation TEXT,
    result TEXT
);

-- Documented red-team events

CREATE TABLE redteam_events (
    event_time BIGINT,
    source_user TEXT,
    source_computer TEXT,
    destination_computer TEXT
);