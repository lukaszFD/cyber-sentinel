-- ============================================================
-- Cyber Sentinel — login of dns_log_processor (#237)
-- ============================================================
-- The program that reads Pi-hole's log runs on the DNS host. Its login can add
-- rows to cyber_sentinel.dns_queries and nothing else: it reads no table, not
-- even its own rows, and changes nothing.
--
-- Run by 04.3 after db_deployment.sql, and by 04.2 before the containers are
-- replaced when an existing installation does not have the role yet.
-- Partitions need no grant: rows go in through the parent table.
-- ============================================================
BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'dns_log_writer') THEN
        CREATE ROLE dns_log_writer;
    END IF;
    ALTER ROLE dns_log_writer WITH LOGIN PASSWORD '{{ vault_dns_log_db_password }}'
        NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 5;
END
$$;
ALTER ROLE dns_log_writer SET statement_timeout = '30s';

GRANT CONNECT ON DATABASE cyber_intelligence TO dns_log_writer;
GRANT USAGE ON SCHEMA cyber_sentinel TO dns_log_writer;
REVOKE ALL ON ALL TABLES IN SCHEMA cyber_sentinel FROM dns_log_writer;
GRANT INSERT (timestamp, query_type, record_type, domain, source_ip, response_ip)
    ON cyber_sentinel.dns_queries TO dns_log_writer;

COMMIT;
