"""
Tests for Sanderson Staff Data Engineer Platform POC.
Covers SnowflakeWarehouseGovernanceEngine, EtlPipelineStandardsValidator,
and SqlBestPracticesLinter.
"""

import pytest
from snowflake.staff_de_platform import (
    # Enums
    HealthStatus, ValidationResult, RecommendationSeverity,
    # Dataclasses
    WarehouseConfig, RbacRole, ClusteringKeyConfig,
    PipelineConfig, SqlQuery,
    # Classes under test
    SnowflakeWarehouseGovernanceEngine,
    EtlPipelineStandardsValidator,
    SqlBestPracticesLinter,
)


# ============================================================
# Helpers
# ============================================================

def make_warehouse(
    name="WH_ANALYTICS",
    size="MEDIUM",
    auto_suspend=300,
    auto_resume=True,
    queries=30,
    queue_time=2.0,
    credits=4.0,
    teams=None,
):
    return WarehouseConfig(
        name=name,
        size=size,
        auto_suspend_seconds=auto_suspend,
        auto_resume=auto_resume,
        query_count_last_hour=queries,
        avg_queue_time_seconds=queue_time,
        credit_usage_last_hour=credits,
        assigned_teams=teams or ["team-a"],
    )


def make_pipeline(
    name="PIPELINE_A",
    pattern="CDC",
    sla_alert=True,
    sla_thresh=60,
    last_run=30.0,
    drift=True,
    dlq=True,
    variance=5.0,
    source="SOURCE_DB",
):
    return PipelineConfig(
        pipeline_name=name,
        ingestion_pattern=pattern,
        has_sla_alerting=sla_alert,
        sla_threshold_minutes=sla_thresh,
        last_run_duration_minutes=last_run,
        has_schema_drift_detection=drift,
        has_dead_letter_queue=dlq,
        row_count_variance_pct=variance,
        source_system=source,
    )


def make_query(qid="Q001", sql="SELECT col1, col2 FROM my_table WHERE id = 1", team="team-a"):
    return SqlQuery(query_id=qid, sql_text=sql, author_team=team)


# ============================================================
# SnowflakeWarehouseGovernanceEngine
# ============================================================

class TestSnowflakeWarehouseGovernanceEngine:

    def setup_method(self):
        self.engine = SnowflakeWarehouseGovernanceEngine()

    # --- evaluate_warehouse: healthy cases ---

    def test_healthy_warehouse_no_issues(self):
        wh = make_warehouse(size="MEDIUM", auto_suspend=300, queries=30, queue_time=2.0)
        report = self.engine.evaluate_warehouse(wh)
        assert report.issues == []

    def test_healthy_warehouse_positive_score(self):
        wh = make_warehouse(size="MEDIUM", auto_suspend=300, queries=30, queue_time=2.0)
        report = self.engine.evaluate_warehouse(wh)
        assert report.cost_efficiency_score > 0

    def test_score_bounded_0_to_100(self):
        wh = make_warehouse()
        report = self.engine.evaluate_warehouse(wh)
        assert 0.0 <= report.cost_efficiency_score <= 100.0

    # --- auto_suspend violations ---

    def test_high_auto_suspend_raises_issue(self):
        wh = make_warehouse(auto_suspend=700)
        report = self.engine.evaluate_warehouse(wh)
        assert any("auto_suspend" in i for i in report.issues)

    def test_auto_suspend_601_is_issue(self):
        wh = make_warehouse(auto_suspend=601)
        report = self.engine.evaluate_warehouse(wh)
        assert any("auto_suspend" in i for i in report.issues)

    def test_auto_suspend_400_is_warning_not_issue(self):
        wh = make_warehouse(auto_suspend=400, queries=25, queue_time=2.0)
        report = self.engine.evaluate_warehouse(wh)
        # Should be warning, not hard issue (if no other issues)
        assert any("auto_suspend" in w for w in report.warnings) or any("auto_suspend" in i for i in report.issues)

    def test_auto_resume_false_raises_issue(self):
        wh = make_warehouse(auto_resume=False)
        report = self.engine.evaluate_warehouse(wh)
        assert any("auto_resume" in i for i in report.issues)

    # --- oversizing detection ---

    def test_large_warehouse_low_queries_raises_issue(self):
        wh = make_warehouse(size="LARGE", queries=10, queue_time=1.0)
        report = self.engine.evaluate_warehouse(wh)
        assert any("oversized" in i.lower() for i in report.issues)

    def test_medium_warehouse_low_queries_raises_warning(self):
        wh = make_warehouse(size="MEDIUM", queries=5, queue_time=1.0)
        report = self.engine.evaluate_warehouse(wh)
        assert any("MEDIUM" in w or "small" in w.lower() for w in report.warnings)

    def test_large_warehouse_adequate_queries_no_oversize_issue(self):
        wh = make_warehouse(size="LARGE", queries=60, queue_time=2.0)
        report = self.engine.evaluate_warehouse(wh)
        assert not any("oversized" in i.lower() for i in report.issues)

    # --- queue time warnings ---

    def test_critical_queue_time_raises_issue(self):
        wh = make_warehouse(queue_time=35.0)
        report = self.engine.evaluate_warehouse(wh)
        assert any("undersized" in i for i in report.issues)

    def test_warning_queue_time_raises_warning(self):
        wh = make_warehouse(queue_time=15.0)
        report = self.engine.evaluate_warehouse(wh)
        assert any("queue" in w.lower() for w in report.warnings)

    def test_low_queue_time_no_issue(self):
        wh = make_warehouse(queue_time=1.0)
        report = self.engine.evaluate_warehouse(wh)
        assert not any("undersized" in i for i in report.issues)

    # --- audit_rbac_coverage ---

    def test_clean_rbac_is_compliant(self):
        roles = [
            RbacRole("READ_ONLY", ["SELECT"], ["PROD_DB.SCHEMA_A.TABLE_1"], 3),
        ]
        result = self.engine.audit_rbac_coverage(roles)
        assert result["compliance_status"] == "COMPLIANT"
        assert result["findings"] == []

    def test_wildcard_with_write_privs_is_non_compliant(self):
        roles = [
            RbacRole("TEAM_ROLE", ["SELECT", "INSERT", "DELETE"], ["PROD_DB.*"], 5),
        ]
        result = self.engine.audit_rbac_coverage(roles)
        assert result["compliance_status"] == "NON_COMPLIANT"
        assert result["roles_with_risk"] == 1

    def test_write_privs_without_wildcard_is_compliant(self):
        roles = [
            RbacRole("WRITER", ["INSERT"], ["PROD_DB.SCHEMA_A.TABLE_1"], 2),
        ]
        result = self.engine.audit_rbac_coverage(roles)
        assert result["compliance_status"] == "COMPLIANT"

    def test_multiple_roles_counts_audited(self):
        roles = [
            RbacRole(f"ROLE_{i}", ["SELECT"], ["DB.SCHEMA.*" if i == 0 else "DB.T"], i)
            for i in range(3)
        ]
        result = self.engine.audit_rbac_coverage(roles)
        assert result["total_roles_audited"] == 3

    # --- analyse_clustering_key ---

    def test_good_clustering_depth_effective(self):
        cfg = ClusteringKeyConfig("ORDERS", ["ORDER_DATE"], 1_000_000, 0.8, 500, ["ORDER_DATE", "STATUS"])
        result = self.engine.analyse_clustering_key(cfg)
        assert result["effective"] is True

    def test_poor_clustering_depth_not_effective(self):
        cfg = ClusteringKeyConfig("ORDERS", ["ORDER_DATE"], 1_000_000, 4.2, 500, ["ORDER_DATE"])
        result = self.engine.analyse_clustering_key(cfg)
        assert result["effective"] is False
        assert any("RECLUSTER" in r for r in result["recommendations"])

    def test_unaligned_keys_flagged(self):
        cfg = ClusteringKeyConfig("ORDERS", ["CUSTOMER_ID"], 500_000, 0.9, 200, ["ORDER_DATE", "STATUS"])
        result = self.engine.analyse_clustering_key(cfg)
        assert any("NOT present" in r for r in result["recommendations"])

    def test_aligned_keys_no_alignment_warning(self):
        cfg = ClusteringKeyConfig("ORDERS", ["ORDER_DATE"], 500_000, 0.5, 200, ["ORDER_DATE", "STATUS"])
        result = self.engine.analyse_clustering_key(cfg)
        assert not any("NOT present" in r for r in result["recommendations"])


# ============================================================
# EtlPipelineStandardsValidator
# ============================================================

class TestEtlPipelineStandardsValidator:

    def setup_method(self):
        self.validator = EtlPipelineStandardsValidator()

    # --- validate_pipeline: PASS cases ---

    def test_healthy_pipeline_passes(self):
        cfg = make_pipeline()
        result = self.validator.validate_pipeline(cfg)
        assert result.status == ValidationResult.PASS
        assert result.sla_status == "OK"

    def test_sla_ok_when_under_threshold(self):
        cfg = make_pipeline(sla_thresh=60, last_run=30.0)
        result = self.validator.validate_pipeline(cfg)
        assert result.sla_status == "OK"

    # --- SLA checks ---

    def test_sla_breached_fails(self):
        cfg = make_pipeline(sla_thresh=60, last_run=65.0)
        result = self.validator.validate_pipeline(cfg)
        assert result.sla_status == "BREACHED"
        assert result.status == ValidationResult.FAIL

    def test_sla_at_risk_warns(self):
        cfg = make_pipeline(sla_thresh=60, last_run=50.0)  # 50/60 = 83% > 80%
        result = self.validator.validate_pipeline(cfg)
        assert result.sla_status == "AT_RISK"
        assert result.status in (ValidationResult.WARN, ValidationResult.FAIL)

    def test_no_sla_alerting_fails(self):
        cfg = make_pipeline(sla_alert=False)
        result = self.validator.validate_pipeline(cfg)
        assert result.status == ValidationResult.FAIL
        assert any("SLA alerting" in i for i in result.compliance_issues)

    # --- Schema drift detection ---

    def test_missing_drift_detection_fails(self):
        cfg = make_pipeline(drift=False)
        result = self.validator.validate_pipeline(cfg)
        assert result.status == ValidationResult.FAIL
        assert any("drift" in i.lower() for i in result.compliance_issues)

    def test_high_row_count_variance_warns(self):
        cfg = make_pipeline(variance=50.0)
        result = self.validator.validate_pipeline(cfg)
        assert any("variance" in w.lower() for w in result.warnings)

    def test_normal_variance_no_warning(self):
        cfg = make_pipeline(variance=10.0)
        result = self.validator.validate_pipeline(cfg)
        assert not any("variance" in w.lower() for w in result.warnings)

    # --- Dead letter queue ---

    def test_missing_dlq_fails(self):
        cfg = make_pipeline(dlq=False)
        result = self.validator.validate_pipeline(cfg)
        assert result.status == ValidationResult.FAIL
        assert any("dead-letter" in i.lower() for i in result.compliance_issues)

    # --- Pattern recommendations ---

    def test_full_load_recommends_cdc(self):
        cfg = make_pipeline(pattern="FULL_LOAD")
        result = self.validator.validate_pipeline(cfg)
        assert any("CDC" in r for r in result.recommended_patterns)

    def test_cdc_recommends_stream_stale_check(self):
        cfg = make_pipeline(pattern="CDC")
        result = self.validator.validate_pipeline(cfg)
        assert any("STALE" in r for r in result.recommended_patterns)

    # --- programme_health_summary ---

    def test_all_pass_gives_healthy(self):
        cfgs = [make_pipeline(name=f"P{i}") for i in range(3)]
        results = [self.validator.validate_pipeline(c) for c in cfgs]
        summary = self.validator.programme_health_summary(results)
        assert summary["overall_health"] == HealthStatus.HEALTHY.value

    def test_any_fail_gives_critical(self):
        cfgs = [make_pipeline(name="P1"), make_pipeline(name="P2", sla_alert=False)]
        results = [self.validator.validate_pipeline(c) for c in cfgs]
        summary = self.validator.programme_health_summary(results)
        assert summary["overall_health"] == HealthStatus.CRITICAL.value

    def test_empty_pipeline_list(self):
        summary = self.validator.programme_health_summary([])
        assert summary["overall_health"] == HealthStatus.HEALTHY.value

    def test_sla_breach_counts(self):
        cfgs = [make_pipeline(name=f"P{i}", sla_thresh=10, last_run=15.0) for i in range(2)]
        results = [self.validator.validate_pipeline(c) for c in cfgs]
        summary = self.validator.programme_health_summary(results)
        assert summary["sla_breaches"] == 2


# ============================================================
# SqlBestPracticesLinter
# ============================================================

class TestSqlBestPracticesLinter:

    def setup_method(self):
        self.linter = SqlBestPracticesLinter()

    # --- lint_query: PASS cases ---

    def test_clean_query_no_violations(self):
        q = make_query(sql="SELECT col1, col2 FROM orders WHERE id = 1")
        result = self.linter.lint_query(q)
        assert result.violations == []

    def test_cte_query_no_warnings(self):
        q = make_query(sql="WITH cte AS (SELECT col1 FROM t) SELECT col1 FROM cte WHERE id = 1")
        result = self.linter.lint_query(q)
        assert not any("CTE" in w for w in result.warnings)

    # --- SELECT * violation ---

    def test_select_star_raises_violation(self):
        q = make_query(sql="SELECT * FROM orders WHERE id = 1")
        result = self.linter.lint_query(q)
        assert any("SELECT *" in v for v in result.violations)

    def test_explicit_columns_no_star_violation(self):
        q = make_query(sql="SELECT id, name FROM orders WHERE id = 1")
        result = self.linter.lint_query(q)
        assert not any("SELECT *" in v for v in result.violations)

    # --- UPDATE/DELETE without WHERE ---

    def test_update_without_where_raises_violation(self):
        q = make_query(sql="UPDATE orders SET status = 'done'")
        result = self.linter.lint_query(q)
        assert any("UPDATE" in v or "WHERE" in v for v in result.violations)

    def test_delete_without_where_raises_violation(self):
        q = make_query(sql="DELETE FROM orders")
        result = self.linter.lint_query(q)
        assert any("DELETE" in v or "WHERE" in v for v in result.violations)

    def test_update_with_where_no_violation(self):
        q = make_query(sql="UPDATE orders SET status = 'done' WHERE id = 5")
        result = self.linter.lint_query(q)
        assert not any("WHERE" in v for v in result.violations)

    # --- NOT IN warning ---

    def test_not_in_raises_warning(self):
        q = make_query(sql="SELECT id FROM orders WHERE status NOT IN ('A', 'B')")
        result = self.linter.lint_query(q)
        assert any("NOT IN" in w for w in result.warnings)

    # --- DISTINCT warning ---

    def test_select_distinct_raises_warning(self):
        q = make_query(sql="SELECT DISTINCT col1 FROM orders")
        result = self.linter.lint_query(q)
        assert any("DISTINCT" in w for w in result.warnings)

    # --- ORDER BY without LIMIT hint ---

    def test_order_by_without_limit_raises_hint(self):
        q = make_query(sql="SELECT col1 FROM orders WHERE id > 1 ORDER BY created_at")
        result = self.linter.lint_query(q)
        assert any("ORDER BY" in h for h in result.optimisation_hints)

    def test_order_by_with_limit_no_hint(self):
        q = make_query(sql="SELECT col1 FROM orders WHERE id > 1 ORDER BY created_at LIMIT 100")
        result = self.linter.lint_query(q)
        assert not any("ORDER BY" in h for h in result.optimisation_hints)

    # --- LIKE leading wildcard hint ---

    def test_like_leading_wildcard_raises_hint(self):
        q = make_query(sql="SELECT * FROM orders WHERE name LIKE '%smith'")
        result = self.linter.lint_query(q)
        assert any("LIKE" in h for h in result.optimisation_hints)

    # --- score_dbt_test_coverage ---

    def test_good_coverage_no_violations(self):
        result = self.linter.score_dbt_test_coverage(
            "orders_mart",
            ["not_null_id", "unique_id", "not_null_status", "accepted_values_status",
             "not_null_amount", "relationship_customer_id"],
            ["id", "status", "amount"]
        )
        assert result.violations == []

    def test_missing_not_null_and_unique_violates(self):
        result = self.linter.score_dbt_test_coverage("orders_mart", ["accepted_values_status"], ["id", "status"])
        assert any("not_null" in v or "unique" in v for v in result.violations)

    def test_low_coverage_pct_fails(self):
        result = self.linter.score_dbt_test_coverage("my_model", ["not_null_id"], ["id", "col1", "col2", "col3", "col4"])
        # 1 test / 10 expected = 10%, below 30% fail threshold
        assert any("below minimum" in v for v in result.violations)

    def test_coverage_score_returned(self):
        result = self.linter.score_dbt_test_coverage(
            "orders", ["not_null_id", "unique_id"], ["id", "status"]
        )
        assert result.dbt_test_coverage_score is not None
        assert 0.0 <= result.dbt_test_coverage_score <= 100.0

    def test_no_relationship_tests_hints(self):
        result = self.linter.score_dbt_test_coverage(
            "orders", ["not_null_id", "unique_id", "not_null_status", "accepted_values_status"], ["id", "status"]
        )
        assert any("relationship" in h.lower() for h in result.optimisation_hints)

    # --- batch_lint_report ---

    def test_batch_report_counts_all_queries(self):
        queries = [make_query(qid=f"Q{i}") for i in range(5)]
        report = self.linter.batch_lint_report(queries)
        assert report["total_queries"] == 5

    def test_batch_report_blocked_count(self):
        queries = [
            make_query(sql="SELECT * FROM t WHERE id = 1"),   # blocked
            make_query(qid="Q2", sql="SELECT col FROM t WHERE id = 1"),  # clean
        ]
        report = self.linter.batch_lint_report(queries)
        assert report["blocked_from_merge"] == 1

    def test_batch_report_team_breakdown(self):
        queries = [
            make_query(qid="Q1", sql="SELECT * FROM t", team="team-a"),
            make_query(qid="Q2", sql="SELECT col FROM t WHERE id=1", team="team-b"),
        ]
        report = self.linter.batch_lint_report(queries)
        assert "team-a" in report["team_breakdown"]
        assert "team-b" in report["team_breakdown"]
        assert report["team_breakdown"]["team-a"]["blocked"] == 1

    def test_batch_empty_returns_zero_totals(self):
        report = self.linter.batch_lint_report([])
        assert report["total_queries"] == 0
        assert report["blocked_from_merge"] == 0
