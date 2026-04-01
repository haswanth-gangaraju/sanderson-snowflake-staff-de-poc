# Sanderson Snowflake Staff Data Engineer POC

Demonstrates staff-level Snowflake data engineering capabilities, covering warehouse governance, ETL pipeline standards validation, and SQL best practices enforcement for a technical authority role overseeing 6 Scrum teams in a financial services environment.

## What This POC Demonstrates

### Snowflake Warehouse Governance Engine (`SnowflakeWarehouseGovernanceEngine`)
- Cost efficiency scoring (0-100) based on virtual warehouse utilisation, queue time, and auto-suspend configuration
- Oversizing detection: LARGE warehouse with < 50 queries/hr → downsize recommendation; MEDIUM with < 20 queries/hr → warning
- Queue time thresholds: ≥10s warning, ≥30s critical (undersized signal)
- RBAC coverage audit: least-privilege enforcement — flags roles with write/DDL privileges on wildcard objects
- Clustering key effectiveness analysis: avg clustering depth assessment + query filter pattern alignment check

### ETL Pipeline Standards Validator (`EtlPipelineStandardsValidator`)
- SLA monitoring compliance: mandatory SLA alerting check, BREACHED/AT_RISK/OK status (80% threshold for AT_RISK)
- Schema drift detection enforcement: schema drift detection absence is a hard compliance failure
- Row count variance proxy: ±30% variance triggers investigation warning
- Dead-letter queue compliance: DLQ absence is a hard failure — prevents silent record drops
- Pattern recommendations: FULL_LOAD → CDC migration advice; CDC → Snowflake Stream STALE monitoring reminder
- Programme-level health aggregation: HEALTHY / DEGRADED / CRITICAL based on pipeline failure distribution

### SQL Best Practices Linter (`SqlBestPracticesLinter`)
- Critical violations (block from merge): SELECT *, UPDATE/DELETE without WHERE, implicit cartesian joins
- Warnings (PR comment required): NOT IN (NULL safety), SELECT DISTINCT (join duplication smell), nested subqueries without CTEs
- Optimisation hints: ORDER BY without LIMIT, LIKE with leading wildcard (prevents pruning)
- dbt test coverage scoring: mandatory not_null + unique, coverage % against 2-tests-per-column standard, relationship test hints
- Batch PR review mode: team-level breakdown of blocked/warned/clean queries for technical authority review sessions

## Running Tests

```bash
pip install -r requirements.txt
pytest tests/ -v
```

57 tests — all passing.

## Tech Stack

- Python 3.11 · pytest · dataclasses
- Snowflake · SQL · dbt · ETL/ELT pipeline architecture
- Airflow / Azure Data Factory · CDC (Snowflake Streams) · RBAC governance
- Financial services data platform · Technical authority standards
