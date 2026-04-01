"""
Sanderson Staff Data Engineer Platform POC
Demonstrates Snowflake warehouse governance, ETL pipeline standards validation,
and SQL best practices enforcement for staff-level technical authority roles.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Optional, Tuple


# ---------------------------------------------------------------------------
# Shared enums
# ---------------------------------------------------------------------------

class HealthStatus(str, Enum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    CRITICAL = "CRITICAL"


class ValidationResult(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class RecommendationSeverity(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


# ---------------------------------------------------------------------------
# Snowflake Warehouse Governance Engine
# ---------------------------------------------------------------------------

@dataclass
class WarehouseConfig:
    name: str
    size: str                   # X-SMALL | SMALL | MEDIUM | LARGE | X-LARGE
    auto_suspend_seconds: int
    auto_resume: bool
    query_count_last_hour: int
    avg_queue_time_seconds: float
    credit_usage_last_hour: float
    assigned_teams: List[str] = field(default_factory=list)


@dataclass
class RbacRole:
    role_name: str
    granted_privileges: List[str]   # e.g. ["SELECT", "INSERT", "CREATE TABLE"]
    objects_covered: List[str]      # e.g. ["PROD_DB.*", "STAGING_DB.SCHEMA_A.*"]
    assigned_to_users: int


@dataclass
class ClusteringKeyConfig:
    table_name: str
    clustering_keys: List[str]
    table_row_count: int
    avg_clustering_depth: float     # < 1.0 ideal, > 3.0 poor
    micro_partition_count: int
    query_patterns: List[str]       # column names most commonly filtered on


@dataclass
class GovernanceReport:
    warehouse_name: str
    cost_efficiency_score: float    # 0-100
    sizing_recommendation: str
    suspend_recommendation: str
    issues: List[str]
    warnings: List[str]


class SnowflakeWarehouseGovernanceEngine:
    """
    Technical authority governance tool for Snowflake warehouse configuration,
    clustering key effectiveness analysis, and RBAC coverage auditing.
    Used to set and enforce standards across 6 Scrum teams.
    """

    WAREHOUSE_CREDITS_PER_HOUR = {
        "X-SMALL": 1, "SMALL": 2, "MEDIUM": 4,
        "LARGE": 8, "X-LARGE": 16,
    }

    # Thresholds for queue time — suggests undersizing
    QUEUE_WARN_SECONDS = 10.0
    QUEUE_CRITICAL_SECONDS = 30.0

    # Minimum query count to justify keeping a warehouse at current size
    MIN_QUERIES_FOR_LARGE = 50
    MIN_QUERIES_FOR_MEDIUM = 20

    def evaluate_warehouse(self, config: WarehouseConfig) -> GovernanceReport:
        """Score warehouse cost efficiency and produce sizing/suspend recommendations."""
        issues: List[str] = []
        warnings: List[str] = []

        credits = self.WAREHOUSE_CREDITS_PER_HOUR.get(config.size.upper(), 0)

        # Auto-suspend check — should be ≤ 300s (5 min) for most use cases
        if config.auto_suspend_seconds > 600:
            issues.append(
                f"auto_suspend_seconds={config.auto_suspend_seconds} is too high (>600s) — "
                "Snowflake credits wasted on idle warehouse. Set ≤300s."
            )
        elif config.auto_suspend_seconds > 300:
            warnings.append(
                f"auto_suspend_seconds={config.auto_suspend_seconds} — consider reducing to ≤300s."
            )

        # Auto-resume should always be enabled
        if not config.auto_resume:
            issues.append("auto_resume=False — queries will fail when warehouse is suspended.")

        # Oversizing detection
        if config.size.upper() == "LARGE" and config.query_count_last_hour < self.MIN_QUERIES_FOR_LARGE:
            issues.append(
                f"LARGE warehouse with only {config.query_count_last_hour} queries/hr — "
                f"likely oversized. Downsize to MEDIUM if avg_queue_time < {self.QUEUE_WARN_SECONDS}s."
            )
        elif config.size.upper() == "MEDIUM" and config.query_count_last_hour < self.MIN_QUERIES_FOR_MEDIUM:
            warnings.append(
                f"MEDIUM warehouse with {config.query_count_last_hour} queries/hr — "
                "consider SMALL if queue time remains low."
            )

        # Queue time — undersizing signal
        if config.avg_queue_time_seconds >= self.QUEUE_CRITICAL_SECONDS:
            issues.append(
                f"avg_queue_time={config.avg_queue_time_seconds}s (≥{self.QUEUE_CRITICAL_SECONDS}s) — "
                "warehouse is undersized; upsize or add a multi-cluster warehouse."
            )
        elif config.avg_queue_time_seconds >= self.QUEUE_WARN_SECONDS:
            warnings.append(
                f"avg_queue_time={config.avg_queue_time_seconds}s — approaching capacity; monitor for upsize."
            )

        # Cost efficiency score (higher = more efficient)
        # Penalise: idle credits (high suspend), low utilisation relative to size
        utilisation_ratio = config.query_count_last_hour / max(credits * 10, 1)
        base_score = min(utilisation_ratio * 50, 50)
        suspend_penalty = max(0, (config.auto_suspend_seconds - 300) / 300 * 20)
        queue_bonus = min(10, (self.QUEUE_WARN_SECONDS - min(config.avg_queue_time_seconds, self.QUEUE_WARN_SECONDS)) / self.QUEUE_WARN_SECONDS * 10)
        score = round(max(0.0, min(base_score - suspend_penalty + queue_bonus + (40 if not issues else 0), 100)), 1)

        sizing_rec = "Current sizing appropriate." if not any("oversized" in i or "undersized" in i for i in issues) else \
            next(i for i in issues if "oversized" in i or "undersized" in i)
        suspend_rec = f"Set auto_suspend_seconds=300 (currently {config.auto_suspend_seconds}s)." \
            if config.auto_suspend_seconds > 300 else "Auto-suspend configuration is optimal."

        return GovernanceReport(
            warehouse_name=config.name,
            cost_efficiency_score=score,
            sizing_recommendation=sizing_rec,
            suspend_recommendation=suspend_rec,
            issues=issues,
            warnings=warnings,
        )

    def audit_rbac_coverage(self, roles: List[RbacRole]) -> Dict:
        """
        Audit RBAC design for least-privilege principle.
        Flags roles with excessive write/DDL privileges or overly broad object coverage.
        """
        findings: List[str] = []
        HIGH_RISK_PRIVS = {"INSERT", "UPDATE", "DELETE", "DROP", "CREATE TABLE", "CREATE SCHEMA"}

        for role in roles:
            privs_upper = {p.upper() for p in role.granted_privileges}
            dangerous = privs_upper & HIGH_RISK_PRIVS

            # Check for wildcard object coverage with write privileges
            has_wildcard = any("*" in obj for obj in role.objects_covered)
            if dangerous and has_wildcard:
                findings.append(
                    f"RBAC RISK: Role '{role.role_name}' has {sorted(dangerous)} privileges "
                    f"on wildcard objects {role.objects_covered} — violates least-privilege principle."
                )

        compliance = "COMPLIANT" if not findings else "NON_COMPLIANT"
        return {
            "total_roles_audited": len(roles),
            "compliance_status": compliance,
            "findings": findings,
            "roles_with_risk": len(findings),
        }

    def analyse_clustering_key(self, config: ClusteringKeyConfig) -> Dict:
        """
        Assess clustering key effectiveness using avg clustering depth and
        alignment to actual query filter patterns.
        """
        recommendations: List[str] = []

        # Depth assessment: < 1 = excellent, 1-3 = acceptable, > 3 = reclustering needed
        if config.avg_clustering_depth > 3.0:
            recommendations.append(
                f"avg_clustering_depth={config.avg_clustering_depth:.1f} (>3.0) — "
                "table needs RECLUSTER; micro-partition overlap is reducing pruning efficiency."
            )
        elif config.avg_clustering_depth > 1.0:
            recommendations.append(
                f"avg_clustering_depth={config.avg_clustering_depth:.1f} — acceptable but monitor; "
                "schedule RECLUSTER if depth exceeds 3.0."
            )

        # Alignment check: are clustering keys in the query filter patterns?
        unaligned = [k for k in config.clustering_keys if k not in config.query_patterns]
        if unaligned:
            recommendations.append(
                f"Clustering keys {unaligned} are NOT present in common query filter patterns "
                f"{config.query_patterns} — clustering keys may be suboptimal; review with query history."
            )

        effective = config.avg_clustering_depth <= 1.0 and not unaligned
        return {
            "table": config.table_name,
            "effective": effective,
            "avg_depth": config.avg_clustering_depth,
            "recommendations": recommendations,
        }


# ---------------------------------------------------------------------------
# ETL Pipeline Standards Validator
# ---------------------------------------------------------------------------

@dataclass
class PipelineConfig:
    pipeline_name: str
    ingestion_pattern: str          # CDC | FULL_LOAD | INCREMENTAL | APPEND_ONLY
    has_sla_alerting: bool
    sla_threshold_minutes: int
    last_run_duration_minutes: float
    has_schema_drift_detection: bool
    has_dead_letter_queue: bool
    row_count_variance_pct: float   # % change from previous run (schema drift proxy)
    source_system: str


@dataclass
class PipelineValidationResult:
    pipeline_name: str
    status: ValidationResult
    sla_status: str                 # OK | BREACHED | AT_RISK
    compliance_issues: List[str]
    warnings: List[str]
    recommended_patterns: List[str]


class EtlPipelineStandardsValidator:
    """
    Validates ETL/ELT pipeline configurations against staff-level engineering
    standards for CDC compliance, SLA monitoring, schema drift detection,
    and dead-letter queue handling.
    """

    # Row count variance beyond this triggers a schema drift warning
    SCHEMA_DRIFT_VARIANCE_THRESHOLD_PCT = 30.0

    # SLA breach is when actual runtime > threshold
    SLA_AT_RISK_PCT = 0.8   # 80% of threshold = at risk

    def validate_pipeline(self, config: PipelineConfig) -> PipelineValidationResult:
        """Apply staff-level ETL standards to a pipeline configuration."""
        issues: List[str] = []
        warnings: List[str] = []
        recommendations: List[str] = []

        # SLA alerting is mandatory
        if not config.has_sla_alerting:
            issues.append(
                f"Pipeline '{config.pipeline_name}' has no SLA alerting — "
                "add Airflow SLA callbacks or Snowflake task failure notifications."
            )

        # SLA status
        if config.last_run_duration_minutes > config.sla_threshold_minutes:
            sla_status = "BREACHED"
            issues.append(
                f"SLA BREACHED: last run {config.last_run_duration_minutes:.1f}min "
                f"> threshold {config.sla_threshold_minutes}min."
            )
        elif config.last_run_duration_minutes >= config.sla_threshold_minutes * self.SLA_AT_RISK_PCT:
            sla_status = "AT_RISK"
            warnings.append(
                f"SLA AT RISK: last run {config.last_run_duration_minutes:.1f}min is "
                f">={int(self.SLA_AT_RISK_PCT*100)}% of threshold {config.sla_threshold_minutes}min."
            )
        else:
            sla_status = "OK"

        # Schema drift detection is mandatory
        if not config.has_schema_drift_detection:
            issues.append(
                "Schema drift detection absent — source schema changes will silently corrupt downstream models. "
                "Add column presence checks and data type validation to pipeline entry point."
            )

        # Row count variance proxy for schema drift
        if abs(config.row_count_variance_pct) > self.SCHEMA_DRIFT_VARIANCE_THRESHOLD_PCT:
            warnings.append(
                f"Row count variance {config.row_count_variance_pct:.1f}% exceeds "
                f"{self.SCHEMA_DRIFT_VARIANCE_THRESHOLD_PCT}% — possible schema drift or upstream data issue. Investigate."
            )

        # Dead-letter queue for non-CDC pipelines processing financial data
        if not config.has_dead_letter_queue:
            issues.append(
                "No dead-letter queue configured — failed records are silently dropped. "
                "Add DLQ routing for records failing validation or transformation."
            )

        # CDC-specific recommendations
        if config.ingestion_pattern == "FULL_LOAD":
            recommendations.append(
                "FULL_LOAD pattern detected — evaluate migration to CDC (Snowflake Streams) "
                "for incremental ingestion; reduces compute cost and improves freshness."
            )
        elif config.ingestion_pattern == "CDC":
            recommendations.append(
                "CDC pattern confirmed — ensure Snowflake Stream STALE check is included in pipeline "
                "health monitoring; stale streams cause silent data loss."
            )

        status = ValidationResult.FAIL if issues else (ValidationResult.WARN if warnings else ValidationResult.PASS)

        return PipelineValidationResult(
            pipeline_name=config.pipeline_name,
            status=status,
            sla_status=sla_status,
            compliance_issues=issues,
            warnings=warnings,
            recommended_patterns=recommendations,
        )

    def programme_health_summary(
        self, results: List[PipelineValidationResult]
    ) -> Dict:
        """Aggregate validation results across all pipelines in a programme."""
        if not results:
            return {"overall_health": HealthStatus.HEALTHY.value, "total": 0}

        failures = [r for r in results if r.status == ValidationResult.FAIL]
        warnings = [r for r in results if r.status == ValidationResult.WARN]
        sla_breaches = [r for r in results if r.sla_status == "BREACHED"]

        if failures or sla_breaches:
            health = HealthStatus.CRITICAL
        elif warnings:
            health = HealthStatus.DEGRADED
        else:
            health = HealthStatus.HEALTHY

        return {
            "total_pipelines": len(results),
            "passing": len([r for r in results if r.status == ValidationResult.PASS]),
            "warning": len(warnings),
            "failing": len(failures),
            "sla_breaches": len(sla_breaches),
            "overall_health": health.value,
        }


# ---------------------------------------------------------------------------
# SQL Best Practices Linter
# ---------------------------------------------------------------------------

@dataclass
class SqlQuery:
    query_id: str
    sql_text: str
    author_team: str
    target_table: Optional[str] = None


@dataclass
class LintResult:
    query_id: str
    violations: List[str]           # CRITICAL: block from merge
    warnings: List[str]             # WARNING: comment required on PR
    optimisation_hints: List[str]
    dbt_test_coverage_score: Optional[float] = None   # 0-100 if dbt model


class SqlBestPracticesLinter:
    """
    Enforces SQL coding standards and anti-pattern detection as a technical
    authority tool across multiple Scrum teams.
    Produces actionable PR feedback for code review cycles.
    """

    # dbt test coverage thresholds
    DBT_COVERAGE_WARN_PCT = 60.0
    DBT_COVERAGE_FAIL_PCT = 30.0

    def lint_query(self, query: SqlQuery) -> LintResult:
        """
        Lint a SQL query for anti-patterns, missing standards,
        and optimisation opportunities.
        """
        sql_upper = query.sql_text.upper()
        violations: List[str] = []
        warnings: List[str] = []
        hints: List[str] = []

        # --- CRITICAL VIOLATIONS ---

        # SELECT * in production queries
        if "SELECT *" in sql_upper and "SELECT * FROM INFORMATION_SCHEMA" not in sql_upper:
            violations.append(
                "SELECT * detected — explicitly list required columns. "
                "SELECT * breaks schema evolution safety and prevents pruning optimisation."
            )

        # Missing WHERE on UPDATE/DELETE
        if ("UPDATE " in sql_upper or "DELETE " in sql_upper) and " WHERE " not in sql_upper:
            violations.append(
                "UPDATE/DELETE without WHERE clause — this will affect ALL rows. "
                "Add a WHERE predicate or use MERGE for conditional upserts."
            )

        # Cartesian join (cross join without explicit keyword)
        if " FROM " in sql_upper and ", " in sql_upper.split(" FROM ")[-1] and " JOIN " not in sql_upper:
            violations.append(
                "Possible implicit cartesian join detected (multiple tables in FROM without JOIN). "
                "Use explicit JOIN syntax with ON conditions."
            )

        # --- WARNINGS ---

        # Subquery where CTE would be cleaner
        if sql_upper.count("SELECT") > 2 and "WITH " not in sql_upper:
            warnings.append(
                "Multiple nested subqueries detected — refactor to CTEs (WITH clause) "
                "for readability and reusability per engineering standards."
            )

        # NOT IN with potential NULL behaviour
        if "NOT IN" in sql_upper:
            warnings.append(
                "NOT IN detected — if the subquery can return NULL values, "
                "NOT IN will filter all rows. Prefer NOT EXISTS or LEFT ANTI JOIN."
            )

        # DISTINCT as a code smell
        if "SELECT DISTINCT" in sql_upper:
            warnings.append(
                "SELECT DISTINCT detected — this often masks a join duplication bug. "
                "Investigate root cause rather than patching with DISTINCT."
            )

        # --- OPTIMISATION HINTS ---

        # ORDER BY without LIMIT in large table context
        if "ORDER BY" in sql_upper and "LIMIT" not in sql_upper and "TOP" not in sql_upper:
            hints.append(
                "ORDER BY without LIMIT — avoid sorting large result sets unless necessary; "
                "Snowflake does not persist sort order. Use ORDER BY only at final presentation layer."
            )

        # LIKE with leading wildcard
        if "LIKE '%" in sql_upper:
            hints.append(
                "LIKE with leading wildcard (LIKE '%...') prevents micro-partition pruning. "
                "Consider ILIKE with a prefix filter or full-text search alternative."
            )

        return LintResult(
            query_id=query.query_id,
            violations=violations,
            warnings=warnings,
            optimisation_hints=hints,
        )

    def score_dbt_test_coverage(
        self, model_name: str, defined_tests: List[str], columns: List[str]
    ) -> LintResult:
        """
        Score dbt test coverage for a model against the engineering standard.
        Mandatory tests: not_null + unique on primary key, not_null on FK columns,
        accepted_values on categorical columns.
        """
        violations: List[str] = []
        warnings: List[str] = []
        hints: List[str] = []

        required_test_patterns = ["not_null", "unique"]
        missing = [t for t in required_test_patterns if not any(t in dt.lower() for dt in defined_tests)]

        if missing:
            violations.append(
                f"Missing mandatory dbt tests: {missing}. "
                "Engineering standard requires not_null + unique on primary key for all models."
            )

        # Coverage score: defined_tests / (columns * 2 expected tests per column)
        expected = max(len(columns) * 2, 1)
        coverage_pct = round(min(len(defined_tests) / expected * 100, 100), 1)

        if coverage_pct < self.DBT_COVERAGE_FAIL_PCT:
            violations.append(
                f"dbt test coverage {coverage_pct}% is below minimum {self.DBT_COVERAGE_FAIL_PCT}% — "
                "BLOCK from merge per engineering standards."
            )
        elif coverage_pct < self.DBT_COVERAGE_WARN_PCT:
            warnings.append(
                f"dbt test coverage {coverage_pct}% is below recommended {self.DBT_COVERAGE_WARN_PCT}% — "
                "add not_null, accepted_values, and relationship tests."
            )

        if len(defined_tests) > 0 and not any("relationship" in t.lower() for t in defined_tests):
            hints.append(
                "No relationship (referential integrity) tests defined — "
                "add dbt relationship tests for FK columns to catch join breakage."
            )

        return LintResult(
            query_id=model_name,
            violations=violations,
            warnings=warnings,
            optimisation_hints=hints,
            dbt_test_coverage_score=coverage_pct,
        )

    def batch_lint_report(self, queries: List[SqlQuery]) -> Dict:
        """
        Run lint across all queries submitted for code review.
        Returns team-level summary for technical authority review.
        """
        results = [self.lint_query(q) for q in queries]
        blocked = [r for r in results if r.violations]
        warned = [r for r in results if r.warnings and not r.violations]

        team_breakdown: Dict[str, Dict] = {}
        for q, r in zip(queries, results):
            team = q.author_team
            if team not in team_breakdown:
                team_breakdown[team] = {"total": 0, "blocked": 0, "warned": 0}
            team_breakdown[team]["total"] += 1
            if r.violations:
                team_breakdown[team]["blocked"] += 1
            elif r.warnings:
                team_breakdown[team]["warned"] += 1

        return {
            "total_queries": len(results),
            "blocked_from_merge": len(blocked),
            "warnings_raised": len(warned),
            "clean": len(results) - len(blocked) - len(warned),
            "team_breakdown": team_breakdown,
        }
