import csv
import io
from datetime import datetime, timedelta, timezone
import json
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy import event, func, select
from sqlalchemy.dialects import postgresql

import shim_enterprise.api.enterprise_deps as enterprise_deps
from shim_enterprise.ai_act.audit_writer import next_link
from shim_enterprise.api.v1 import management
from shim_enterprise.api.v1.router import management_router
from shim_enterprise.billing.ledger import (
    DurableAccountingRepository,
    FinalizationCommand,
    QuotaPolicySnapshot,
    QuotaReservationCommand,
    TerminalAction,
)
from shim_enterprise.billing.models import AuditIntent, CostBudget, RequestLifecycle
from shim_enterprise.compliance.models import (
    ComplianceConnector,
    ComplianceForwardTarget,
)
from shim_enterprise.compliance.services.forwarder import DELIVERY_EVENT
from shim_enterprise.core.database import get_db
from shim_enterprise.observability.analytics_projection import RequestLog
from shim_enterprise.observability.model_inventory import UNSPECIFIED_MODEL
from shim_enterprise.outbox.models import OutboxEvent
from shim_enterprise.tenants.models import ApiKey, Organization, User
from shim_enterprise.billing.read_models import BillingReadModels
from shim.gateway.contracts.ids import TenantId
from shim.gateway.kernel.result import UNSPECIFIED_PROVIDER_MODEL


@pytest.mark.asyncio
async def test_profile_patch_can_clear_full_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        full_name="Previous name",
    )
    session = SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock())
    expected = object()
    monkeypatch.setattr(management.members, "_audit", AsyncMock())
    monkeypatch.setattr(
        management.members,
        "_user_view",
        AsyncMock(return_value=expected),
    )

    result = await management.members.update_profile(
        management.members.UserPatch(full_name=None),
        user,
        session,
    )

    assert result is expected
    assert user.full_name is None
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_provider_patch_can_clear_nullable_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid4()
    row = SimpleNamespace(
        id=uuid4(),
        organization_id=tenant_id,
        provider="openai",
        aws_role_arn=None,
        name="Primary",
        monthly_limit_usd=10,
        verified_at=datetime.now(timezone.utc),
    )
    user = SimpleNamespace(organization_id=tenant_id)
    session = SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock())
    monkeypatch.setattr(
        management.providers,
        "_owned_provider_secret",
        AsyncMock(return_value=row),
    )
    monkeypatch.setattr(management.providers, "_audit", AsyncMock())

    result = await management.providers.update_provider_secret(
        row.id,
        management.providers.ProviderSecretPatch(name=None, monthly_limit_usd=None),
        user,
        session,
    )

    assert result is row
    assert row.name is None
    assert row.monthly_limit_usd is None
    assert row.verified_at is not None
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["openai", "anthropic", "google"])
async def test_provider_key_rotation_clears_verification(
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
) -> None:
    tenant_id = uuid4()
    row = SimpleNamespace(
        id=uuid4(),
        organization_id=tenant_id,
        provider=provider,
        aws_role_arn=None,
        name="Primary",
        monthly_limit_usd=10,
        secret_ref="fernet:v2:old",
        secret_backend="fernet",
        secret_version="v2",
        masked_key="sk-old",
        verified_at=datetime.now(timezone.utc),
    )
    store = SimpleNamespace(
        rotate_secret=AsyncMock(return_value="fernet:v2:new"),
        delete_secret=AsyncMock(),
    )
    session = SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock())
    monkeypatch.setattr(
        management.providers, "_owned_provider_secret", AsyncMock(return_value=row)
    )
    monkeypatch.setattr(management.providers, "_audit", AsyncMock())
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)

    await management.providers.update_provider_secret(
        row.id,
        management.providers.ProviderSecretPatch(key="sk-replacement-key"),
        SimpleNamespace(organization_id=tenant_id),
        session,
    )

    assert row.verified_at is None
    assert row.secret_ref == "fernet:v2:new"
    store.rotate_secret.assert_awaited_once_with(
        TenantId(tenant_id),
        "fernet:v2:old",
        "sk-replacement-key",
        expected_purpose=f"provider:{provider}:api-key",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["openai", "anthropic", "google"])
async def test_provider_secret_creation_uses_provider_purpose(
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
) -> None:
    tenant_id = uuid4()
    store = SimpleNamespace(put_secret=AsyncMock(return_value="fernet:v2:stored"))
    session = SimpleNamespace(
        add=lambda _row: None,
        flush=AsyncMock(),
        commit=AsyncMock(),
        refresh=AsyncMock(),
    )
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)
    monkeypatch.setattr(management.providers, "_audit", AsyncMock())

    row = await management.providers.create_provider_secret(
        management.providers.ProviderSecretInput(
            provider=provider, key="provider-api-key"
        ),
        SimpleNamespace(organization_id=tenant_id, is_verified=True),
        session,
    )

    assert row.organization_id == tenant_id
    assert row.provider == provider
    store.put_secret.assert_awaited_once_with(
        TenantId(tenant_id),
        f"provider:{provider}:api-key",
        "provider-api-key",
        {"provider": provider},
    )


@pytest.mark.asyncio
async def test_admin_can_revoke_a_pending_member_invite(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid4()
    invite = SimpleNamespace(
        id=uuid4(),
        organization_id=tenant_id,
        role="member",
        accepted_at=None,
        revoked_at=None,
    )
    session = SimpleNamespace(
        execute=AsyncMock(
            return_value=SimpleNamespace(scalar_one_or_none=lambda: invite)
        ),
        commit=AsyncMock(),
    )
    audit = AsyncMock()
    monkeypatch.setattr(management.members, "_audit", audit)

    await management.members.revoke_team_invite(
        invite.id,
        SimpleNamespace(custom_role_id=None, organization_id=tenant_id, role="admin"),
        session,
    )

    assert invite.revoked_at is not None
    audit.assert_awaited_once()
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("user_role", "invite_role", "accepted", "status_code"),
    [("admin", "admin", False, 403), ("owner", "member", True, 409)],
)
async def test_invite_revocation_preserves_role_and_acceptance_boundaries(
    user_role: str,
    invite_role: str,
    accepted: bool,
    status_code: int,
) -> None:
    tenant_id = uuid4()
    invite = SimpleNamespace(
        id=uuid4(),
        organization_id=tenant_id,
        role=invite_role,
        accepted_at=datetime.now(timezone.utc) if accepted else None,
        revoked_at=None,
    )
    session = SimpleNamespace(
        execute=AsyncMock(
            return_value=SimpleNamespace(scalar_one_or_none=lambda: invite)
        ),
        commit=AsyncMock(),
    )

    with pytest.raises(management.HTTPException) as error:
        await management.members.revoke_team_invite(
            invite.id,
            SimpleNamespace(
                custom_role_id=None, organization_id=tenant_id, role=user_role
            ),
            session,
        )

    assert error.value.status_code == status_code
    session.commit.assert_not_awaited()


@pytest.mark.parametrize("field", ["notify_targets", "enabled"])
def test_budget_patch_rejects_null_for_non_nullable_fields(field: str) -> None:
    with pytest.raises(ValidationError, match="field cannot be null"):
        management.budgets.BudgetPatch.model_validate({field: None})


@pytest.mark.parametrize("details", [{}, None, {"lifecycle_status": "legacy"}])
def test_request_activity_marks_missing_or_legacy_status_unknown(details) -> None:
    assert management.activity._request_activity_status(details) == "unknown"


def test_request_activity_recognizes_estimated_usage() -> None:
    assert (
        management.activity._request_usage_estimated({"usage_estimated": True}) is True
    )
    assert (
        management.activity._request_usage_estimated({"usage_estimated": False})
        is False
    )


@pytest.mark.asyncio
async def test_request_activity_is_tenant_scoped_filterable_and_safe() -> None:
    tenant_id = uuid4()
    summary_row = SimpleNamespace(
        requests=14,
        completed=6,
        provider_error=1,
        client_disconnected=1,
        timeout=1,
        cancelled=1,
        internal_error=0,
        rejected=2,
        failed=1,
        unknown=1,
        prompt_tokens=120,
        completion_tokens=40,
        pii_detected_requests=4,
        policy_failed=1,
        p95_completed_shim_latency_ms=401.2,
        settled_spend_usd=Decimal("1.25000000"),
        unpriced_requests=0,
        outcome_complete=5,
        outcome_truncated=0,
        outcome_empty=0,
        outcome_refused=1,
        outcome_filtered=0,
        outcome_none=8,
    )
    row = SimpleNamespace(
        id=uuid4(),
        request_id="req-safe",
        timestamp=datetime(2026, 7, 1, 12, tzinfo=timezone.utc),
        path="/v1/responses",
        model="gpt-5-nano",
        details={
            "lifecycle_status": "completed",
            "provider": "openai",
            "usage_estimated": False,
            "completion_outcome": "refused",
            "rule_matches": [],
            "rule_matches_truncated": False,
            "approval_id": "0b3c3c4e-6a59-4c2f-9d68-6f4c6b1f2a10",
        },
        prompt_tokens=12,
        completion_tokens=4,
        cost_usd=0.125,
        latency_ms=350,
        pii_detected=True,
        tags=["research", "safe"],
        cost_center="research",
        team="platform",
    )
    session = SimpleNamespace(
        execute=AsyncMock(
            side_effect=(
                SimpleNamespace(one=lambda: summary_row),
                SimpleNamespace(
                    all=lambda: [
                        (
                            row,
                            Decimal("0.12500000"),
                            {"TR_NATIONAL_ID": 1},
                            {"probe": {"n": 1}, "versions": {"probe": "1"}},
                            None,
                            None,
                        )
                    ]
                ),
            )
        ),
    )
    start = datetime(2026, 7, 1, tzinfo=timezone.utc)
    end = datetime(2026, 7, 2, tzinfo=timezone.utc)

    page = await management.activity.list_requests(
        start=start,
        end=end,
        status_filter="completed",
        model="gpt-5-nano",
        request_id="req-safe",
        pii_detected=True,
        tag=" Research ",
        cost_center=" Research ",
        system_prompt_hash=None,
        limit=25,
        offset=5,
        user=SimpleNamespace(
            custom_role_id=None, role="owner", organization_id=tenant_id
        ),
        session=session,
    )

    assert page.total == 14
    assert page.summary.requests == page.total
    assert page.limit == 25
    assert page.offset == 5
    assert page.generated_at.tzinfo is timezone.utc
    assert page.summary.technical_success_rate == pytest.approx(6 / 8)
    assert page.summary.technical_failures == 2
    assert page.summary.policy_rejections == 3
    assert page.summary.p95_completed_shim_latency_ms == 401
    assert page.summary.settled_spend_usd == Decimal("1.25000000")
    assert page.summary.prompt_tokens == 120
    assert page.summary.completion_tokens == 40
    assert page.summary.pii_detected_requests == 4
    assert page.summary.status_counts.unknown == 1
    assert page.model_dump(mode="json")["summary"]["settled_spend_usd"] == (
        "1.25000000"
    )
    assert page.items[0].cost_usd == Decimal("0.12500000")
    assert page.items[0].model_dump(mode="json")["cost_usd"] == "0.12500000"
    assert set(management.activity.RequestActivityView.model_fields) == {
        "request_id",
        "created_at",
        "endpoint",
        "model",
        "status",
        "prompt_tokens",
        "completion_tokens",
        "usage_estimated",
        "cost_usd",
        "cost_complete",
        "shim_latency_ms",
        "pii_detected",
        "tags",
        "task_id",
        "cost_center",
        "provider",
        "team",
        "provider_finish_reasons",
        "completion_outcome",
        "repeat_chain_length",
        "ttft_ms",
        "provider_latency_ms",
        "cached_input_tokens",
        "warnings",
        "system_prompt_hash",
        "deployment_kind",
        "pii_entities",
        "monitored_entities",
        "blocked_entities",
        "bulk_disclosure",
        "injection_markers",
        "media_parts",
        "media_unscanned",
        "media_images",
        "media_images_truncated",
        "documents",
        "document_entities",
        "restore_withheld",
        "response_entities",
        "response_analysis",
        "rule_matches",
        "rule_matches_truncated",
        "settings_applied",
        "transforms_applied",
        "attempt_group_id",
        "attempt_number",
        "attempt_reason",
        "attempt_rule_id",
        "route_decision",
        "shadow_of",
        "approval_id",
        "content_archived",
        "savings",
        "shadow_comparison",
        "semantic_check",
    }
    assert page.items[0].response_entities == {"TR_NATIONAL_ID": 1}
    assert str(page.items[0].approval_id) == "0b3c3c4e-6a59-4c2f-9d68-6f4c6b1f2a10"
    assert page.items[0].rule_matches == []
    assert page.items[0].rule_matches_truncated is False
    assert page.items[0].response_analysis == {
        "probe": {"n": 1},
        "versions": {"probe": "1"},
    }
    assert page.items[0].provider_finish_reasons is None
    assert page.items[0].completion_outcome == "refused"
    assert page.summary.outcome_counts.model_dump() == {
        "complete": 5,
        "truncated": 0,
        "empty": 0,
        "refused": 1,
        "filtered": 0,
        "none": 8,
    }
    assert page.items[0].repeat_chain_length is None
    assert page.items[0].shim_latency_ms is None
    assert "latency_ms" not in page.items[0].model_dump()
    assert "request_duration_ms" not in page.items[0].model_dump()
    assert page.items[0].ttft_ms is None
    assert page.items[0].provider_latency_ms is None
    assert page.items[0].system_prompt_hash is None
    assert page.items[0].deployment_kind is None
    assert page.items[0].cost_complete is True
    assert page.summary.cost_complete is True
    assert page.summary.unpriced_requests == 0
    assert page.items[0].provider == "openai"
    assert page.items[0].usage_estimated is False
    assert page.items[0].team == "platform"

    summary_statement = session.execute.await_args_list[0].args[0]
    rows_statement = session.execute.await_args_list[1].args[0]
    for statement in (summary_statement, rows_statement):
        compiled = statement.compile(dialect=postgresql.dialect())
        sql = str(compiled)
        assert "request_logs.organization_id =" in sql
        assert "jsonb_array_elements_text" in sql
        assert "ILIKE" in sql
        assert "ESCAPE" in sql
        assert "request_logs.timestamp >=" in sql
        assert "request_logs.timestamp <=" in sql
        assert "request_logs.pii_detected = true" in sql
        assert tenant_id in compiled.params.values()
        assert "research" in compiled.params.values()
        assert "gpt-5-nano" in compiled.params.values()
    assert "LEFT OUTER JOIN request_lifecycle ON request_lifecycle.organization_id" in (
        str(rows_statement.compile(dialect=postgresql.dialect()))
    )
    summary_compiled = summary_statement.compile(dialect=postgresql.dialect())
    summary_sql = str(summary_compiled)
    assert "percentile_cont" in summary_sql
    assert "shim_latency_ms" in summary_compiled.params.values()
    assert "WITHIN GROUP (ORDER BY request_logs.latency_ms)" not in summary_sql
    assert "IS NULL" in summary_sql
    assert "NOT IN" in summary_sql
    assert "spend_settlement" in summary_compiled.params.values()
    assert "usage_estimated" in summary_compiled.params.values()
    assert "LIMIT" not in summary_sql
    assert "OFFSET" not in summary_sql
    list_sql = str(rows_statement.compile(dialect=postgresql.dialect()))
    assert "request_logs.timestamp DESC, request_logs.id DESC" in list_sql
    assert "usage_ledger.event_type =" in list_sql


def test_request_activity_summary_has_null_technical_metrics_without_denominator() -> (
    None
):
    summary = management.activity._request_activity_summary(
        SimpleNamespace(
            requests=2,
            completed=0,
            provider_error=0,
            client_disconnected=1,
            timeout=0,
            cancelled=0,
            internal_error=0,
            rejected=1,
            failed=0,
            unknown=0,
            prompt_tokens=0,
            completion_tokens=0,
            pii_detected_requests=0,
            policy_failed=0,
            p95_completed_shim_latency_ms=None,
            settled_spend_usd=Decimal("0"),
            unpriced_requests=0,
            outcome_complete=0,
            outcome_truncated=0,
            outcome_empty=0,
            outcome_refused=0,
            outcome_filtered=0,
            outcome_none=2,
        )
    )

    assert summary.technical_success_rate is None
    assert summary.outcome_counts.none == 2
    assert summary.p95_completed_shim_latency_ms is None
    assert summary.policy_rejections == 1


@pytest.mark.asyncio
async def test_request_activity_rejects_an_inverted_period() -> None:
    with pytest.raises(management.HTTPException) as exc_info:
        await management.activity.list_requests(
            start=datetime(2026, 7, 2, tzinfo=timezone.utc),
            end=datetime(2026, 7, 1, tzinfo=timezone.utc),
            status_filter=None,
            model=None,
            request_id=None,
            pii_detected=None,
            tag=None,
            cost_center=None,
            system_prompt_hash=None,
            limit=50,
            offset=0,
            user=SimpleNamespace(organization_id=uuid4()),
            session=SimpleNamespace(),
        )

    assert exc_info.value.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    (
        "provider",
        "setting_name",
        "base_url",
        "verification_url",
        "expected_headers",
    ),
    [
        (
            "openai",
            "OPENAI_BASE_URL",
            "https://api.openai.com/v1/",
            "https://api.openai.com/v1/models",
            {"authorization": "Bearer sk-sensitive"},
        ),
        (
            "anthropic",
            "ANTHROPIC_BASE_URL",
            "https://api.anthropic.com/",
            "https://api.anthropic.com/v1/models",
            {
                "x-api-key": "sk-sensitive",
                "anthropic-version": "2023-06-01",
            },
        ),
        (
            "google",
            "GOOGLE_BASE_URL",
            "https://generativelanguage.googleapis.com/",
            "https://generativelanguage.googleapis.com/v1beta/models",
            {"x-goog-api-key": "sk-sensitive"},
        ),
    ],
)
async def test_provider_verification_updates_only_conclusive_results(
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    setting_name: str,
    base_url: str,
    verification_url: str,
    expected_headers: dict[str, str],
) -> None:
    tenant_id = uuid4()
    row = SimpleNamespace(
        id=uuid4(),
        organization_id=tenant_id,
        provider=provider,
        aws_role_arn=None,
        name=None,
        monthly_limit_usd=None,
        secret_ref="fernet:v2:provider",
        verified_at=None,
    )
    user = SimpleNamespace(organization_id=tenant_id)
    session = SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock())
    client = SimpleNamespace(
        get=AsyncMock(return_value=SimpleNamespace(status_code=200))
    )
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(http_client=client))
    )
    store = SimpleNamespace(get_secret=AsyncMock(return_value="sk-sensitive"))
    monkeypatch.setattr(
        management.providers, "_owned_provider_secret", AsyncMock(return_value=row)
    )
    monkeypatch.setattr(management.providers, "_audit", AsyncMock())
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)
    monkeypatch.setattr(management.providers.settings, setting_name, base_url)

    await management.providers.verify_provider_secret(row.id, request, user, session)

    assert row.verified_at is not None
    client.get.assert_awaited_once_with(
        verification_url,
        headers=expected_headers,
    )
    store.get_secret.assert_awaited_once_with(
        TenantId(tenant_id),
        "fernet:v2:provider",
        expected_purpose=f"provider:{provider}:api-key",
    )

    row.verified_at = datetime.now(timezone.utc)
    client.get.return_value = SimpleNamespace(status_code=429)
    with pytest.raises(management.HTTPException) as unavailable:
        await management.providers.verify_provider_secret(
            row.id, request, user, session
        )
    assert unavailable.value.status_code == 503
    assert row.verified_at is not None

    client.get.return_value = SimpleNamespace(status_code=401)
    with pytest.raises(management.HTTPException) as rejected:
        await management.providers.verify_provider_secret(
            row.id, request, user, session
        )
    assert rejected.value.status_code == 400
    assert row.verified_at is None


@pytest.mark.asyncio
async def test_request_export_streams_all_filtered_rows_and_neutralizes_formulas(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid4()
    row = SimpleNamespace(
        id=uuid4(),
        request_id="=unsafe",
        timestamp=datetime(2026, 7, 1, tzinfo=timezone.utc),
        path="/v1/responses",
        model="gpt-5-nano",
        details={
            "provider": "openai",
            "lifecycle_status": "completed",
            "provider_finish_reasons": {"status": "incomplete"},
            "completion_outcome": "truncated",
            "repeat_chain_length": 2,
            "ttft_ms": 42.5,
            "provider_latency_ms": 812,
            "shim_latency_ms": 0,
            "deployment_kind": "internal",
            "pii_entities": {},
            "blocked_entities": {"SECRET": 1},
            "cached_input_tokens": 10,
            "warnings": ["MODEL_DEPRECATED", "CACHE_NOT_APPLIED"],
            "rule_matches": [
                {
                    "rule_id": "falcon",
                    "kind": "term",
                    "action": "block",
                    "state": "monitor",
                    "count": 2,
                }
            ],
            "approval_id": "0b3c3c4e-6a59-4c2f-9d68-6f4c6b1f2a10",
        },
        prompt_tokens=10,
        completion_tokens=2,
        latency_ms=100,
        pii_detected=False,
        tags=["+formula"],
        cost_center="platform",
        team="@ops",
    )
    session = SimpleNamespace(
        scalar=AsyncMock(return_value=1),
        execute=AsyncMock(
            return_value=SimpleNamespace(
                all=lambda: [
                    (
                        row,
                        Decimal("0.000001"),
                        None,
                        {"versions": {"probe": "1"}, "probe": {"n": 1}},
                        None,
                        {"version": 1},
                    )
                ]
            )
        ),
        commit=AsyncMock(),
    )
    audit = AsyncMock()
    monkeypatch.setattr(management.activity, "_audit", audit)

    response = await management.activity.export_requests(
        start=None,
        end=None,
        status_filter="completed",
        model=None,
        request_id=None,
        pii_detected=None,
        tag=None,
        cost_center=None,
        system_prompt_hash=None,
        user=SimpleNamespace(
            custom_role_id=None, role="owner", organization_id=tenant_id
        ),
        session=session,
    )
    content = b"".join([chunk async for chunk in response.body_iterator]).decode(
        "utf-8-sig"
    )

    assert "request_id,created_at" in content
    assert "'=unsafe" in content
    assert "'+formula" in content
    assert "'@ops" in content
    exported = list(csv.DictReader(content.splitlines()))[0]
    assert exported["provider_finish_reasons"] == '{"status": "incomplete"}'
    assert exported["completion_outcome"] == "truncated"
    assert exported["repeat_chain_length"] == "2"
    assert exported["ttft_ms"] == "42.5"
    assert exported["provider_latency_ms"] == "812"
    header = list(exported)
    assert header.index("provider_latency_ms") == header.index("ttft_ms") + 1
    assert exported["deployment_kind"] == "internal"
    assert exported["system_prompt_hash"] == ""
    assert exported["shim_latency_ms"] == "0"
    assert "request_duration_ms" not in exported
    assert "latency_ms" not in exported
    assert exported["cost_complete"] == "True"
    assert exported["pii_entities"] == "{}"
    assert exported["monitored_entities"] == ""
    assert exported["blocked_entities"] == '{"SECRET": 1}'
    assert exported["response_entities"] == ""
    assert exported["response_analysis"] == '{"probe":{"n":1},"versions":{"probe":"1"}}'
    assert json.loads(exported["rule_matches"]) == [
        {
            "rule_id": "falcon",
            "kind": "term",
            "action": "block",
            "state": "monitor",
            "count": 2,
        }
    ]
    assert exported["approval_id"] == "0b3c3c4e-6a59-4c2f-9d68-6f4c6b1f2a10"
    assert exported["shadow_comparison"] == '{"version": 1}'
    assert exported["cached_input_tokens"] == "10"
    assert exported["warnings"] == "MODEL_DEPRECATED,CACHE_NOT_APPLIED"
    assert audit.await_args.args[2] == "tenant.requests_exported"
    assert audit.await_args.kwargs["details"]["rows"] == 1
    session.commit.assert_awaited_once()
    statement = session.execute.await_args.args[0]
    compiled = statement.compile(dialect=postgresql.dialect())
    count_compiled = session.scalar.await_args.args[0].compile(
        dialect=postgresql.dialect()
    )
    assert "request_logs.organization_id =" in str(compiled)
    assert tenant_id in compiled.params.values()
    assert "LIMIT" in str(compiled)
    assert 10_000 in compiled.params.values()
    assert "LIMIT" in str(count_compiled)
    assert 10_001 in count_compiled.params.values()
    assert "usage_ledger" not in str(count_compiled)


@pytest.mark.asyncio
async def test_request_export_rejects_oversized_window_before_query() -> None:
    end = datetime(2026, 8, 1, tzinfo=timezone.utc)
    session = SimpleNamespace(scalar=AsyncMock(), execute=AsyncMock())

    with pytest.raises(management.HTTPException, match="31 days") as error:
        await management.activity.export_requests(
            start=end - timedelta(days=32),
            end=end,
            status_filter=None,
            model=None,
            request_id=None,
            pii_detected=None,
            tag=None,
            cost_center=None,
            system_prompt_hash=None,
            user=SimpleNamespace(organization_id=uuid4()),
            session=session,
        )

    assert error.value.status_code == 422
    session.scalar.assert_not_awaited()
    session.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_request_export_rejects_more_than_10000_rows() -> None:
    session = SimpleNamespace(
        scalar=AsyncMock(return_value=10_001),
        execute=AsyncMock(),
    )

    with pytest.raises(management.HTTPException, match="10000 rows") as error:
        await management.activity.export_requests(
            start=None,
            end=None,
            status_filter=None,
            model=None,
            request_id=None,
            pii_detected=None,
            tag=None,
            cost_center=None,
            system_prompt_hash=None,
            user=SimpleNamespace(
                custom_role_id=None, role="owner", organization_id=uuid4()
            ),
            session=session,
        )

    assert error.value.status_code == 422
    session.execute.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("group_by", "sql_fragment"),
    [
        ("provider", "request_lifecycle.provider"),
        ("team", "request_lifecycle.metadata"),
        ("team_id", "request_lifecycle.metadata"),
    ],
)
async def test_billing_breakdown_supports_request_time_provider_and_team(
    group_by: str,
    sql_fragment: str,
) -> None:
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(all=lambda: []))
    )
    tenant_id = uuid4()

    await BillingReadModels().breakdown(
        session,
        tenant_id=TenantId(tenant_id),
        start_at=datetime(2026, 7, 1, tzinfo=timezone.utc),
        end_at=datetime(2026, 7, 2, tzinfo=timezone.utc),
        group_by=group_by,
        limit=10,
    )

    compiled = session.execute.await_args.args[0].compile(dialect=postgresql.dialect())
    sql = str(compiled)
    assert sql_fragment in sql
    assert "request_logs" not in sql
    assert "request_lifecycle.reconciled_at" in sql
    assert tenant_id in compiled.params.values()


def test_billing_exports_render_safe_csv_and_pdf() -> None:
    record = SimpleNamespace(
        key="=formula",
        request_count=2,
        prompt_tokens=20,
        completion_tokens=5,
        cost_usd=Decimal("0.12345678"),
        unpriced_requests=0,
    )
    start = datetime(2026, 7, 1, tzinfo=timezone.utc)
    end = datetime(2026, 7, 2, tzinfo=timezone.utc)

    exported = management.usage._billing_breakdown_csv(
        [record], {"=formula": "=team"}
    ).decode("utf-8-sig")
    assert "'=formula" in exported and "'=team" in exported
    assert management.usage._billing_breakdown_pdf(
        [record], {}, "provider", start, end
    ).startswith(b"%PDF")


@pytest.mark.asyncio
async def test_billing_export_rejects_more_than_31_days_before_query() -> None:
    end = datetime(2026, 8, 1, tzinfo=timezone.utc)
    session = SimpleNamespace(execute=AsyncMock())

    with pytest.raises(management.HTTPException, match="31 days") as error:
        await management.usage.export_billing_breakdown(
            start_date=end - timedelta(days=32),
            end_date=end,
            group_by="model",
            format="csv",
            user=SimpleNamespace(organization_id=uuid4()),
            session=session,
        )

    assert error.value.status_code == 422
    session.execute.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("operation", "extra"),
    [
        (management.usage.billing_usage, {}),
        (management.usage.billing_breakdown, {"group_by": "model", "limit": 100}),
    ],
)
async def test_synchronous_billing_views_reject_more_than_31_days_before_query(
    operation,
    extra: dict[str, object],
) -> None:
    end = datetime(2026, 8, 1, tzinfo=timezone.utc)
    session = SimpleNamespace(execute=AsyncMock())

    with pytest.raises(management.HTTPException, match="31 days") as error:
        await operation(
            start_date=end - timedelta(days=32),
            end_date=end,
            user=SimpleNamespace(organization_id=uuid4()),
            session=session,
            **extra,
        )

    assert error.value.status_code == 422
    session.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_billing_usage_rejects_more_than_500_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    daily_usage = AsyncMock(return_value=[object()] * 501)
    monkeypatch.setattr(BillingReadModels, "daily_usage", daily_usage)

    with pytest.raises(management.HTTPException, match="500 rows") as error:
        await management.usage.billing_usage(
            start_date=None,
            end_date=None,
            user=SimpleNamespace(organization_id=uuid4()),
            session=SimpleNamespace(),
        )

    assert error.value.status_code == 422


@pytest.mark.asyncio
async def test_billing_export_caps_grouped_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    end = datetime(2026, 8, 1, tzinfo=timezone.utc)
    session = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(all=lambda: [])),
        commit=AsyncMock(),
    )
    monkeypatch.setattr(management.usage, "_audit", AsyncMock())

    response = await management.usage.export_billing_breakdown(
        start_date=end - timedelta(days=30),
        end_date=end,
        group_by="model",
        format="csv",
        user=SimpleNamespace(organization_id=uuid4()),
        session=session,
    )

    statement = session.execute.await_args.args[0]
    compiled = statement.compile(dialect=postgresql.dialect())
    assert response.status_code == 200
    assert "LIMIT" in str(compiled)
    assert 501 in compiled.params.values()


@pytest.mark.asyncio
async def test_billing_export_rejects_more_than_500_groups(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    record = SimpleNamespace(
        key="model",
        request_count=1,
        prompt_tokens=1,
        completion_tokens=1,
        cost_usd=Decimal("0.01"),
    )
    breakdown = AsyncMock(return_value=[record] * 501)
    monkeypatch.setattr(BillingReadModels, "breakdown", breakdown)

    with pytest.raises(management.HTTPException, match="500 groups") as error:
        await management.usage.export_billing_breakdown(
            start_date=None,
            end_date=None,
            group_by="model",
            format="csv",
            user=SimpleNamespace(organization_id=uuid4()),
            session=SimpleNamespace(),
        )

    assert error.value.status_code == 422


def test_budget_thresholds_are_fractions_and_say_so() -> None:
    with pytest.raises(ValidationError, match="thresholds are fractions") as refused:
        management.budgets.BudgetInput(
            scope_type="org",
            limit_usd=1,
            alert_thresholds=[50],
            notify_targets=[{"kind": "slack", "endpoint": "https://hooks.example"}],
        )
    assert "50 is outside (0, 5]" in str(refused.value)

    accepted = management.budgets.BudgetInput(
        scope_type="org",
        limit_usd=1,
        alert_thresholds=[0.5, 1.0],
        notify_targets=[{"kind": "slack", "endpoint": "https://hooks.example"}],
    )
    assert accepted.alert_thresholds == [0.5, 1.0]
    schema = management.budgets.BudgetInput.model_json_schema()["properties"]
    assert "0.8 means 80 percent" in schema["alert_thresholds"]["description"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "method", "status_code"),
    [("auditor", "GET", 200), ("auditor", "POST", 403), ("member", "GET", 403)],
)
async def test_auditor_reads_the_model_registry_without_writing(
    monkeypatch: pytest.MonkeyPatch, role: str, method: str, status_code: int
) -> None:
    user = SimpleNamespace(
        role=role, custom_role_id=None, organization_id=uuid4(), is_active=True
    )
    monkeypatch.setattr(
        enterprise_deps, "get_invite_user", AsyncMock(return_value=user)
    )
    session = SimpleNamespace(
        execute=AsyncMock(
            return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=list))
        )
    )
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[get_db] = lambda: session

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        response = await client.request(
            method, "/api/v1/management/model-deployments", json={}
        )

    assert response.status_code == status_code


@pytest.mark.asyncio
async def test_plan_upgrade_error_names_the_eligible_plans(db) -> None:
    organization = Organization(
        id=uuid4(), name="Free plan", slug=f"free-plan-{uuid4().hex}", tier="free"
    )
    db.add(organization)
    await db.flush()

    with pytest.raises(management.HTTPException) as refused:
        await management._common._require_entitlement(db, organization.id, "team_rbac")

    assert refused.value.status_code == 403
    assert refused.value.detail == {
        "code": "PLAN_UPGRADE_REQUIRED",
        "feature": "team_rbac",
        "current_plan": "free",
        "eligible_plans": ["agency", "enterprise"],
        "message": "This feature needs one of the plans listed in eligible_plans.",
    }


@pytest.mark.asyncio
async def test_organization_wide_reads_need_an_organization_reader(
    db, test_user_with_org
) -> None:
    routes = [
        ("GET", "/api/v1/management/overview"),
        ("GET", "/api/v1/management/billing/usage"),
        ("GET", "/api/v1/management/billing/breakdown"),
        ("GET", "/api/v1/management/billing/export"),
        ("GET", "/api/v1/management/cost/budgets"),
        ("GET", "/api/v1/compliance/overview"),
        ("GET", "/api/v1/compliance/audit/logs"),
        ("POST", "/api/v1/compliance/audit/verify"),
        ("POST", "/api/v1/compliance/reports/audit"),
        ("GET", "/api/v1/compliance/oversight/policies"),
        ("GET", "/api/v1/compliance/oversight"),
        ("GET", "/api/v1/compliance/connectors"),
        ("GET", f"/api/v1/compliance/connectors/{uuid4()}"),
        ("GET", "/api/v1/compliance/findings"),
        ("GET", "/api/v1/compliance/findings/summary"),
        ("GET", "/api/v1/compliance/forward-targets"),
        ("POST", "/api/v1/compliance/reports/kvkk"),
    ]
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: (
        test_user_with_org
    )
    application.dependency_overrides[get_db] = lambda: db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        test_user_with_org.role = "member"
        refused = [
            (await client.request(method, path, json={})).json()["detail"]
            for method, path in routes
        ]
        admitted = {}
        for role in ("owner", "admin", "auditor"):
            test_user_with_org.role = role
            admitted[role] = [
                (await client.request(method, path, json={})).status_code
                for method, path in routes
            ]

    assert refused == ["Organization reader required"] * len(routes)
    # The connector route looks up a random id.
    expected = [404 if "/connectors/" in path else 200 for _, path in routes]
    assert admitted == {"owner": expected, "admin": expected, "auditor": expected}


def _stored_extra(details: dict[str, object]) -> dict[str, object]:
    return next_link(
        None,
        {"organization_id": str(uuid4()), "extra": {"subject_id": "x", **details}},
        salt="audit-salt",
        now=datetime.now(timezone.utc),
        gateway_version="shim-gateway/test",
    )["extra"]


@pytest.mark.asyncio
async def test_relaxing_privacy_records_before_after_and_forwards_once_per_target(
    db, test_user_with_org, audit_events
) -> None:
    test_user_with_org.role = "admin"
    tenant_id = test_user_with_org.organization_id
    connector = ComplianceConnector(
        organization_id=tenant_id,
        provider="openai",
        secret_ref="fernet:v2:connector",
        secret_backend="fernet",
        secret_version="v2",
        masked_key="masked",
    )
    db.add(connector)
    await db.flush()
    targets = [
        ComplianceForwardTarget(
            organization_id=tenant_id,
            connector_id=connector_id,
            endpoint_origin=f"https://siem-{index}.example",
            secret_ref=f"fernet:v2:target-{index}",
            secret_backend="fernet",
            secret_version="v2",
            enabled=enabled,
        )
        for index, (connector_id, enabled) in enumerate(
            ((connector.id, True), (None, True), (connector.id, False))
        )
    ]
    db.add_all(targets)
    await db.flush()
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))

    await management.configuration.update_privacy_settings(
        management.configuration.PrivacyPatch(
            block_email=False, block_phone=False, block_secrets=True
        ),
        request,
        test_user_with_org,
        db,
    )
    relaxed_events = {
        event["endpoint"]: event for event in await audit_events(tenant_id)
    }
    delivery_events = (
        await db.scalars(
            select(OutboxEvent).where(
                OutboxEvent.organization_id == tenant_id,
                OutboxEvent.event_type == DELIVERY_EVENT,
            )
        )
    ).all()
    deliveries = [event.payload for event in delivery_events]
    await management.configuration.update_privacy_settings(
        management.configuration.PrivacyPatch(block_email=True),
        request,
        test_user_with_org,
        db,
    )
    restored_events = [
        event
        for event in await audit_events(tenant_id)
        if event["request_id"]
        not in {event["request_id"] for event in relaxed_events.values()}
    ]

    assert set(relaxed_events) == {
        "tenant.privacy_policy_updated",
        "tenant.privacy_protection_relaxed",
    }
    updated = relaxed_events["tenant.privacy_policy_updated"]
    relaxed = relaxed_events["tenant.privacy_protection_relaxed"]
    assert updated["extra"]["before"] == {"block_email": True, "block_phone": True}
    assert updated["extra"]["after"] == {"block_email": False, "block_phone": False}
    assert relaxed["extra"]["relaxed"] == ["block_email", "block_phone"]
    assert sorted(delivery["target_id"] for delivery in deliveries) == sorted(
        str(target.id) for target in targets[:2]
    )
    assert all(
        event.idempotency_key.endswith(
            f":privacy_protection_relaxed:{relaxed['request_id']}"
        )
        for event in delivery_events
    )
    assert {
        json.dumps(delivery["body"] | {"occurred_at": None}, sort_keys=True)
        for delivery in deliveries
    } == {
        json.dumps(
            {
                "source": "shim",
                "event_type": "tenant_policy",
                "kind": "privacy_protection_relaxed",
                "fields": ["block_email", "block_phone"],
                "actor": str(test_user_with_org.id),
                "actor_email": test_user_with_org.email,
                "occurred_at": None,
            },
            sort_keys=True,
        )
    }
    assert [event["endpoint"] for event in restored_events] == [
        "tenant.privacy_policy_updated"
    ]
    assert restored_events[0]["extra"]["after"] == {"block_email": True}
    assert (
        await db.scalar(
            select(func.count()).where(
                OutboxEvent.organization_id == tenant_id,
                OutboxEvent.event_type == DELIVERY_EVENT,
            )
        )
        == 2
    )


@pytest.mark.asyncio
async def test_privacy_defaults_and_entity_actions_round_trip(
    db, test_user_with_org, audit_events
) -> None:
    test_user_with_org.role = "admin"
    tenant_id = test_user_with_org.organization_id
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))

    row = await management.configuration.ensure_privacy_defaults(db, tenant_id)
    await db.refresh(row)
    assert (
        row.entity_actions,
        row.placeholder_mode,
        row.bulk_threshold,
        row.response_scan,
    ) == ({}, "random", 50, "off")
    defaults = management.configuration.PrivacySettings.model_validate(
        await management.configuration.get_privacy_settings(test_user_with_org, db)
    )
    assert defaults.entity_actions == {}
    assert set(defaults.effective_actions.values()) == {"mask"}

    updated = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(
                block_email=False,
                entity_actions={
                    "SECRET": "block",
                    "PHONE_NUMBER": "monitor",
                    "PERSON_NAME_TR": "off",
                },
            ),
            request,
            test_user_with_org,
            db,
        )
    )
    unchanged = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(block_phone=True),
            request,
            test_user_with_org,
            db,
        )
    )
    cleared = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(entity_actions={}),
            request,
            test_user_with_org,
            db,
        )
    )

    assert updated.entity_actions == {
        "SECRET": "block",
        "PHONE_NUMBER": "monitor",
        "PERSON_NAME_TR": "off",
    }
    assert updated.effective_actions["PERSON_NAME_TR"] == "off"
    assert updated.effective_actions["SECRET"] == "block"
    assert updated.effective_actions["PHONE_NUMBER"] == "monitor"
    assert updated.effective_actions["EMAIL_ADDRESS"] == "off"
    assert updated.effective_actions["DB_URI"] == "mask"
    assert unchanged.entity_actions == updated.entity_actions
    assert cleared.entity_actions == {}
    assert cleared.effective_actions["SECRET"] == "mask"
    assert cleared.effective_actions["PERSON_NAME_TR"] == "mask"
    policy_updates = [
        event["extra"]
        for event in await audit_events(tenant_id)
        if event["endpoint"] == "tenant.privacy_policy_updated"
    ]
    assert policy_updates[0]["before"]["entity_actions"] == {}
    assert policy_updates[0]["after"]["entity_actions"] == {
        "SECRET": "block",
        "PHONE_NUMBER": "monitor",
        "PERSON_NAME_TR": "off",
    }
    assert "effective_actions" not in policy_updates[0]["after"]


@pytest.mark.parametrize(
    "body",
    [
        {"entity_actions": None},
        {"entity_actions": {"PERSON": "mask"}},
        {"entity_actions": {"SECRET": "warn"}},
        {"entity_actions": {"SECRET": "mask_last4"}},
        {"entity_actions": {"EMAIL_ADDRESS": "mask_last4"}},
    ],
)
def test_privacy_patch_rejects_null_and_unknown_entity_actions(body) -> None:
    with pytest.raises(ValidationError):
        management.configuration.PrivacyPatch.model_validate(body)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("before", "after", "relaxed"),
    [
        ({"SECRET": "block"}, {}, ["entity_actions.SECRET"]),
        ({}, {"EMAIL_ADDRESS": "monitor"}, ["entity_actions.EMAIL_ADDRESS"]),
        ({"SECRET": "monitor"}, {"SECRET": "block"}, None),
        ({}, {"IBAN_CODE": "mask"}, None),
        ({}, {"CREDIT_CARD": "mask_last4"}, ["entity_actions.CREDIT_CARD"]),
        ({"IBAN_CODE": "mask_last4"}, {"IBAN_CODE": "mask"}, None),
        (
            {"IBAN_CODE": "mask_last4"},
            {"IBAN_CODE": "monitor"},
            ["entity_actions.IBAN_CODE"],
        ),
        ({}, {"PERSON_NAME_TR": "mask"}, None),
        ({"PERSON_NAME_TR": "mask"}, {}, None),
        ({}, {"PERSON_NAME_TR": "off"}, ["entity_actions.PERSON_NAME_TR"]),
        ({"PERSON_NAME_TR": "off"}, {}, None),
        (
            {"PERSON_NAME_TR": "block"},
            {"PERSON_NAME_TR": "monitor"},
            ["entity_actions.PERSON_NAME_TR"],
        ),
    ],
)
async def test_lowering_an_entity_action_is_a_relaxation(
    db, test_user_with_org, audit_events, before, after, relaxed
) -> None:
    test_user_with_org.role = "admin"
    tenant_id = test_user_with_org.organization_id
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))
    await management.configuration.update_privacy_settings(
        management.configuration.PrivacyPatch(entity_actions=before),
        request,
        test_user_with_org,
        db,
    )
    seen = {event["request_id"] for event in await audit_events(tenant_id)}

    await management.configuration.update_privacy_settings(
        management.configuration.PrivacyPatch(entity_actions=after),
        request,
        test_user_with_org,
        db,
    )

    events = {
        event["endpoint"]: event["extra"]
        for event in await audit_events(tenant_id)
        if event["request_id"] not in seen
    }
    assert events.get("tenant.privacy_protection_relaxed", {}).get("relaxed") == relaxed


@pytest.mark.asyncio
async def test_profile_key_budget_run_and_exports_record_one_audit_event_each(
    db, test_api_key, test_user_with_org, audit_events
) -> None:
    user = test_user_with_org
    user.role = "owner"
    tenant_id = user.organization_id
    organization = await db.get(Organization, tenant_id)
    assert organization is not None
    previous_name = organization.name

    await management.members.update_profile(
        management.members.UserPatch(
            full_name="Renamed User", organization_name="Renamed"
        ),
        user,
        db,
    )
    await management.api_keys.update_api_key(
        test_api_key.id,
        management.api_keys.ApiKeyPatch(cost_center="finance"),
        user,
        db,
    )
    await management.budgets.evaluate_budgets(user, db)
    exported = await management.activity.export_requests(
        start=None,
        end=None,
        status_filter=None,
        model=None,
        request_id=None,
        pii_detected=None,
        tag=None,
        cost_center=None,
        system_prompt_hash=None,
        user=user,
        session=db,
    )
    content = b"".join([chunk async for chunk in exported.body_iterator])
    await management.usage.export_billing_breakdown(
        None, None, "model", "csv", user, db
    )

    events = await audit_events(tenant_id)
    extra = {event["endpoint"]: event["extra"] for event in events}
    assert sorted(event["endpoint"] for event in events) == [
        "tenant.api_key_updated",
        "tenant.billing_exported",
        "tenant.budgets_evaluated",
        "tenant.profile_updated",
        "tenant.requests_exported",
    ]
    assert all(event["actor"] == str(user.id) for event in events)
    profile = extra["tenant.profile_updated"]
    assert (profile["before"], profile["after"]) == (
        {"organization_name": previous_name},
        {"organization_name": "Renamed"},
    )
    # A person's name never enters the immutable chain; only the fact that it changed.
    assert profile["full_name_changed"] is True
    assert "Renamed User" not in str(profile)
    key = extra["tenant.api_key_updated"]
    assert (key["before"], key["after"]) == (
        {"cost_center": None},
        {"cost_center": "finance"},
    )
    assert extra["tenant.budgets_evaluated"]["budgets_evaluated"] == 0
    # The export holds only its header: its own audit event is not a request row.
    assert content.decode("utf-8-sig").count("\n") == 1
    assert extra["tenant.requests_exported"]["rows"] == 0
    assert {
        name: extra["tenant.billing_exported"][name]
        for name in ("group_by", "format", "rows")
    } == {"group_by": "model", "format": "csv", "rows": 0}


@pytest.mark.asyncio
async def test_budget_changes_record_changed_fields_and_target_origins(
    db, test_user_with_org, monkeypatch: pytest.MonkeyPatch
) -> None:
    budget = CostBudget(
        organization_id=test_user_with_org.organization_id,
        scope_type="org",
        limit_usd=Decimal("10"),
        alert_thresholds=[0.8, 1.0],
        notify_targets=[
            {
                "kind": "webhook",
                "endpoint_origin": "https://alerts.example",
                "secret_ref": "fernet:v2:budget-target",
            }
        ],
    )
    db.add(budget)
    await db.flush()
    audit = AsyncMock()
    monkeypatch.setattr(management.budgets, "_audit", audit)
    monkeypatch.setattr(management.budgets, "_delete_budget_targets", AsyncMock())

    await management.budgets.update_budget(
        budget.id,
        management.budgets.BudgetPatch(limit_usd=Decimal("20"), enabled=False),
        test_user_with_org,
        db,
    )
    await management.budgets.delete_budget(budget.id, test_user_with_org, db)

    updated, deleted = (call.kwargs["details"] for call in audit.await_args_list)
    assert updated == {
        "before": {"limit_usd": "10", "enabled": True},
        "after": {"limit_usd": "20", "enabled": False},
        "policy_version": 1,
    }
    assert set(deleted) == {"before", "policy_version"}
    assert deleted["policy_version"] == 2
    assert deleted["before"]["notify_targets"] == [
        {"kind": "webhook", "endpoint_origin": "https://alerts.example"}
    ]
    assert "budget-target" not in json.dumps(_stored_extra(deleted))


@pytest.mark.asyncio
async def test_provider_key_rotation_records_the_rotation_and_never_the_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "sk-proj-" + "0" * 40
    row = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        provider="openai",
        aws_role_arn=None,
        name="Primary",
        monthly_limit_usd=Decimal("10"),
        secret_ref="fernet:v2:old-reference",
        secret_backend="fernet",
        secret_version="v2",
        masked_key="sk-...0000",
        verified_at=None,
    )
    store = SimpleNamespace(
        rotate_secret=AsyncMock(return_value="fernet:v2:new-reference"),
        delete_secret=AsyncMock(),
    )
    audit = AsyncMock()
    monkeypatch.setattr(
        management.providers, "_owned_provider_secret", AsyncMock(return_value=row)
    )
    monkeypatch.setattr(management.providers, "_audit", audit)
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)

    await management.providers.update_provider_secret(
        row.id,
        management.providers.ProviderSecretPatch(key=secret, name="Renamed"),
        SimpleNamespace(organization_id=row.organization_id),
        SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock()),
    )

    details = audit.await_args.kwargs["details"]
    assert details == {
        "before": {"name": "Primary"},
        "after": {"name": "Renamed"},
        "key_rotated": True,
    }
    stored = json.dumps(_stored_extra(details))
    assert not any(secret[i : i + 8] in stored for i in range(len(secret) - 7))
    assert "reference" not in stored and row.masked_key not in stored


@pytest.mark.asyncio
async def test_team_attached_unlabelled_key_is_broken_down_by_team_id(
    db, test_api_key
) -> None:
    team_id = uuid4()
    repository = DurableAccountingRepository()
    now = datetime.now(timezone.utc)
    for policy_team in (team_id, None):
        request_id = f"req_team_breakdown_{uuid4().hex}"
        await repository.reserve_quota(
            db,
            QuotaReservationCommand(
                tenant_id=test_api_key.organization_id,
                api_key_id=test_api_key.id,
                request_id=request_id,
                requested_model="gpt-5.6-luna",
                source_endpoint="chat.completions",
                started_at=now,
                reconciliation_due_at=now + timedelta(minutes=2),
                estimated_input_tokens=1,
                maximum_output_tokens=1,
                policy=QuotaPolicySnapshot(
                    "team-breakdown", None, None, None, team_id=policy_team
                ),
            ),
        )
        await repository.finalize(
            db,
            FinalizationCommand(
                tenant_id=test_api_key.organization_id,
                request_id=request_id,
                quota_action=TerminalAction.SETTLE,
                prompt_tokens=1,
                completion_tokens=1,
            ),
        )

    async def breakdown(group_by: str) -> dict[str, int]:
        rows = await BillingReadModels().breakdown(
            db,
            tenant_id=TenantId(test_api_key.organization_id),
            start_at=now - timedelta(minutes=1),
            end_at=datetime.now(timezone.utc) + timedelta(minutes=1),
            group_by=group_by,
            limit=10,
        )
        return {row.key: row.request_count for row in rows}

    assert await breakdown("team_id") == {str(team_id): 1, "unassigned": 1}
    assert await breakdown("team") == {"untagged": 2}


@pytest.mark.asyncio
async def test_turning_stable_placeholders_on_is_a_relaxation_and_off_is_not(
    db, test_user_with_org, audit_events
) -> None:
    test_user_with_org.role = "admin"
    tenant_id = test_user_with_org.organization_id
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))
    defaults = management.configuration.PrivacySettings.model_validate(
        await management.configuration.get_privacy_settings(test_user_with_org, db)
    )

    stable = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(placeholder_mode="stable"),
            request,
            test_user_with_org,
            db,
        )
    )
    random = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(placeholder_mode="random"),
            request,
            test_user_with_org,
            db,
        )
    )

    assert (defaults.placeholder_mode, stable.placeholder_mode) == ("random", "stable")
    assert random.placeholder_mode == "random"
    events = await audit_events(tenant_id)
    assert [
        event["extra"]["relaxed"]
        for event in events
        if event["endpoint"] == "tenant.privacy_protection_relaxed"
    ] == [["placeholder_mode"]]
    assert [
        (
            event["extra"]["before"]["placeholder_mode"],
            event["extra"]["after"]["placeholder_mode"],
        )
        for event in events
        if event["endpoint"] == "tenant.privacy_policy_updated"
    ] == [("random", "stable"), ("stable", "random")]


@pytest.mark.parametrize("mode", [None, "fixed"])
def test_privacy_patch_rejects_an_unknown_placeholder_mode(mode) -> None:
    with pytest.raises(ValidationError):
        management.configuration.PrivacyPatch.model_validate({"placeholder_mode": mode})


@pytest.mark.parametrize("field", ["placeholder_mode", "response_scan"])
def test_the_privacy_patch_contract_advertises_no_value_for_an_absent_mode(
    field,
) -> None:
    schema = management.configuration.PrivacyPatch.model_json_schema()["properties"][
        field
    ]

    # A generated client sends an advertised default on every PUT.
    assert schema.get("default") is None
    with pytest.raises(ValidationError):
        management.configuration.PrivacyPatch.model_validate({field: None})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("before", "after", "relaxed"),
    [
        (50, 100, ["bulk_threshold"]),
        (50, None, ["bulk_threshold"]),
        (50, 20, None),
        (None, 50, None),
        (50, 50, None),
    ],
)
async def test_raising_or_clearing_the_bulk_threshold_is_a_relaxation(
    db, test_user_with_org, audit_events, before, after, relaxed
) -> None:
    test_user_with_org.role = "admin"
    tenant_id = test_user_with_org.organization_id
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))
    await management.configuration.update_privacy_settings(
        management.configuration.PrivacyPatch(bulk_threshold=before),
        request,
        test_user_with_org,
        db,
    )
    seen = {event["request_id"] for event in await audit_events(tenant_id)}

    updated = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(bulk_threshold=after),
            request,
            test_user_with_org,
            db,
        )
    )

    events = {
        event["endpoint"]: event["extra"]
        for event in await audit_events(tenant_id)
        if event["request_id"] not in seen
    }
    assert updated.bulk_threshold == after
    assert events.get("tenant.privacy_protection_relaxed", {}).get("relaxed") == relaxed
    if before != after:
        updated_event = events["tenant.privacy_policy_updated"]
        assert updated_event["after"]["bulk_threshold"] == after


# The column is a PostgreSQL integer: a larger value must be a 422, not a 500.
@pytest.mark.parametrize("threshold", [1, 0, -5, "many", 2**31])
def test_privacy_patch_rejects_a_bulk_threshold_outside_its_range(threshold) -> None:
    with pytest.raises(ValidationError):
        management.configuration.PrivacyPatch.model_validate(
            {"bulk_threshold": threshold}
        )


@pytest.mark.asyncio
async def test_turning_the_response_scan_off_is_a_relaxation_and_on_is_not(
    db, test_user_with_org, audit_events
) -> None:
    test_user_with_org.role = "admin"
    tenant_id = test_user_with_org.organization_id
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))
    defaults = management.configuration.PrivacySettings.model_validate(
        await management.configuration.get_privacy_settings(test_user_with_org, db)
    )

    modes = [
        management.configuration.PrivacySettings.model_validate(
            await management.configuration.update_privacy_settings(
                management.configuration.PrivacyPatch(response_scan=mode),
                request,
                test_user_with_org,
                db,
            )
        ).response_scan
        for mode in ("count", "off")
    ]

    events = await audit_events(tenant_id)
    assert defaults.response_scan == "off" and modes == ["count", "off"]
    assert [
        event["extra"]["relaxed"]
        for event in events
        if event["endpoint"] == "tenant.privacy_protection_relaxed"
    ] == [["response_scan"]]
    assert [
        event["extra"]["after"]["response_scan"]
        for event in events
        if event["endpoint"] == "tenant.privacy_policy_updated"
    ] == ["count", "off"]
    with pytest.raises(ValidationError):
        management.configuration.PrivacyPatch.model_validate({"response_scan": "mask"})


@pytest.mark.asyncio
async def test_the_request_list_filters_on_one_warning_code() -> None:
    filters = await management.activity._request_filters(
        None,  # type: ignore[arg-type]
        SimpleNamespace(custom_role_id=None, role="owner", organization_id=uuid4()),
        start=None,
        end=None,
        status_filter=None,
        model=None,
        request_id=None,
        pii_detected=None,
        tag=None,
        cost_center=None,
        warning="CACHE_NOT_APPLIED",
    )

    compiled = filters[-1].compile(dialect=postgresql.dialect())
    assert "request_logs.details @>" in str(compiled)
    assert {"warnings": ["CACHE_NOT_APPLIED"]} in compiled.params.values()


@pytest.mark.asyncio
async def test_the_request_list_filters_on_one_rule_id() -> None:
    filters = await management.activity._request_filters(
        None,  # type: ignore[arg-type]
        SimpleNamespace(custom_role_id=None, role="owner", organization_id=uuid4()),
        start=None,
        end=None,
        status_filter=None,
        model=None,
        request_id=None,
        pii_detected=None,
        tag=None,
        cost_center=None,
        rule_id="falcon",
    )

    compiled = filters[-1].compile(dialect=postgresql.dialect())
    assert "request_logs.details @>" in str(compiled)
    assert {"rule_matches": [{"rule_id": "falcon"}]} in compiled.params.values()


@pytest.mark.asyncio
async def test_the_request_list_filters_on_one_approval_id() -> None:
    approval_id = uuid4()
    filters = await management.activity._request_filters(
        None,  # type: ignore[arg-type]
        SimpleNamespace(custom_role_id=None, role="owner", organization_id=uuid4()),
        start=None,
        end=None,
        status_filter=None,
        model=None,
        request_id=None,
        pii_detected=None,
        tag=None,
        cost_center=None,
        approval_id=approval_id,
    )

    compiled = filters[-1].compile(dialect=postgresql.dialect())
    assert "request_logs.details @>" in str(compiled)
    assert {"approval_id": str(approval_id)} in compiled.params.values()


@pytest.mark.asyncio
async def test_the_request_list_filters_on_one_semantic_check_outcome() -> None:
    filters = await management.activity._request_filters(
        None,  # type: ignore[arg-type]
        SimpleNamespace(custom_role_id=None, role="owner", organization_id=uuid4()),
        start=None,
        end=None,
        status_filter=None,
        model=None,
        request_id=None,
        pii_detected=None,
        tag=None,
        cost_center=None,
        semantic_outcome="matched",
    )

    compiled = filters[-1].compile(dialect=postgresql.dialect())
    assert "request_logs.details @>" in str(compiled)
    assert {"semantic_check": {"outcome": "matched"}} in compiled.params.values()


_HASH_A = "hmac-sha256:v1:" + "a" * 64
_HASH_B = "hmac-sha256:v1:" + "b" * 64


def _prompt_lifecycle(
    organization_id,
    started_at: datetime,
    prompt_hash: str | None,
    *,
    api_key_id=None,
    status: str = "completed",
    outcome: str | None = "complete",
    latency: int | None = 10,
    model: str = "gpt-5-mini",
):
    return RequestLifecycle(
        request_id=f"req_prompt_{uuid4().hex}",
        organization_id=organization_id,
        actor_type="api_key" if api_key_id else "internal",
        api_key_id=api_key_id,
        source_endpoint="chat.completions",
        status=status,
        requested_model=model,
        stream=False,
        started_at=started_at,
        lifecycle_metadata={
            "system_prompt_hash": prompt_hash,
            "completion_outcome": outcome,
            "shim_latency_ms": latency,
        },
    )


@pytest.mark.asyncio
async def test_prompt_versions_group_by_hash_in_one_query(db, test_api_key) -> None:
    tenant_id = test_api_key.organization_id
    other = Organization(id=uuid4(), name="Other", slug=f"prompt-{uuid4().hex}")
    db.add(other)
    await db.flush()
    t0 = datetime.now(timezone.utc) - timedelta(hours=1)
    key = test_api_key.id
    db.add_all(
        [
            _prompt_lifecycle(tenant_id, t0, _HASH_A, api_key_id=key, latency=10),
            _prompt_lifecycle(
                tenant_id,
                t0 + timedelta(seconds=1),
                _HASH_A,
                api_key_id=key,
                outcome="truncated",
                latency=20,
            ),
            _prompt_lifecycle(
                tenant_id,
                t0 + timedelta(seconds=2),
                _HASH_A,
                api_key_id=key,
                outcome="truncated",
                latency=30,
                model="gpt-5-nano",
            ),
            _prompt_lifecycle(tenant_id, t0 + timedelta(seconds=10), _HASH_B),
            _prompt_lifecycle(
                tenant_id,
                t0 + timedelta(seconds=11),
                _HASH_B,
                status="provider_error",
                outcome=None,
                latency=None,
            ),
            _prompt_lifecycle(tenant_id, t0 - timedelta(seconds=5), None),
            _prompt_lifecycle(other.id, t0, "hmac-sha256:v1:" + "c" * 64),
            _prompt_lifecycle(tenant_id, t0 - timedelta(days=8), _HASH_A),
        ]
    )
    await db.flush()
    owner = SimpleNamespace(
        custom_role_id=None, role="owner", organization_id=tenant_id
    )
    connection = (await db.connection()).sync_connection
    statements = []

    def count(*_args) -> None:
        statements.append(1)

    event.listen(connection, "before_cursor_execute", count)
    try:
        page = await management.activity.list_prompt_versions(
            None, None, None, None, owner, db
        )
    finally:
        event.remove(connection, "before_cursor_execute", count)

    # One SET LOCAL work_mem, then the single grouped query: no per-hash reads.
    assert len(statements) == 2
    assert page.truncated is False
    assert [item.system_prompt_hash for item in page.items] == [_HASH_B, _HASH_A, None]
    newest, version_a, unhashed = page.items
    assert (version_a.first_seen, version_a.last_seen) == (
        t0,
        t0 + timedelta(seconds=2),
    )
    assert version_a.requests == 3
    assert version_a.api_keys == [key]
    assert version_a.models == ["gpt-5-mini", "gpt-5-nano"]
    assert version_a.outcomes.model_dump() == {
        "complete": 1,
        "truncated": 2,
        "empty": 0,
        "refused": 0,
        "filtered": 0,
    }
    assert (version_a.failed, version_a.p95_shim_latency_ms) == (0, 29)
    assert (newest.requests, newest.failed, newest.p95_shim_latency_ms) == (2, 1, 10)
    assert newest.api_keys == []
    assert unhashed.requests == 1
    by_key = await management.activity.list_prompt_versions(
        None, None, uuid4(), None, owner, db
    )
    by_model = await management.activity.list_prompt_versions(
        None, None, None, "NANO", owner, db
    )
    assert by_key.items == []
    assert [(item.system_prompt_hash, item.requests) for item in by_model.items] == [
        (_HASH_A, 1)
    ]


@pytest.mark.asyncio
async def test_prompt_versions_count_budget_denials_as_policy_not_failure(
    db, test_org
) -> None:
    t0 = datetime.now(timezone.utc) - timedelta(hours=1)
    rows = [
        _prompt_lifecycle(test_org.id, t0, _HASH_A, status=status, outcome=None)
        for status in ("failed", "failed", "provider_error")
    ]
    db.add_all(rows)
    db.add(
        AuditIntent(
            request_id=rows[0].request_id,
            organization_id=test_org.id,
            actor_type="internal",
            event_type="preflight",
            audit_policy_mode="best_effort",
            usage_summary={"spend_denied": 1},
            lifecycle_status="failed",
        )
    )
    await db.flush()
    owner = SimpleNamespace(
        custom_role_id=None, role="owner", organization_id=test_org.id
    )

    (version,) = (
        await management.activity.list_prompt_versions(
            None, None, None, None, owner, db
        )
    ).items

    # The same rule as the request summary's technical failures.
    assert (version.requests, version.failed) == (3, 2)


@pytest.mark.asyncio
async def test_prompt_versions_say_when_no_model_was_named(db, test_org) -> None:
    t0 = datetime.now(timezone.utc) - timedelta(hours=1)
    db.add_all(
        _prompt_lifecycle(test_org.id, t0, _HASH_A, model=model)
        for model in (UNSPECIFIED_PROVIDER_MODEL, "gpt-5-mini")
    )
    await db.flush()
    owner = SimpleNamespace(
        custom_role_id=None, role="owner", organization_id=test_org.id
    )

    (version,) = (
        await management.activity.list_prompt_versions(
            None, None, None, None, owner, db
        )
    ).items

    assert sorted(version.models) == ["gpt-5-mini", UNSPECIFIED_MODEL]


@pytest.mark.asyncio
async def test_prompt_versions_stop_at_200_and_bound_the_window(db, test_org) -> None:
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    db.add_all(
        _prompt_lifecycle(
            test_org.id,
            start + timedelta(seconds=index),
            f"hmac-sha256:v1:{index:064x}",
        )
        for index in range(201)
    )
    await db.flush()
    owner = SimpleNamespace(
        custom_role_id=None, role="owner", organization_id=test_org.id
    )

    page = await management.activity.list_prompt_versions(
        None, None, None, None, owner, db
    )

    assert (len(page.items), page.truncated) == (200, True)
    assert page.items[0].system_prompt_hash == f"hmac-sha256:v1:{200:064x}"
    now = datetime.now(timezone.utc)
    for window in ((now, now - timedelta(seconds=1)), (now - timedelta(days=32), now)):
        with pytest.raises(management.HTTPException) as refused:
            await management.activity.list_prompt_versions(
                *window, None, None, owner, db
            )
        assert refused.value.status_code == 422


@pytest.mark.asyncio
async def test_prompt_versions_are_for_readers_and_requests_filter_by_hash(
    db, test_user_with_org, test_api_key
) -> None:
    user = test_user_with_org
    now = datetime.now(timezone.utc)
    db.add_all(
        RequestLog(
            request_id=f"req_prompt_{uuid4().hex}",
            api_key_id=test_api_key.id,
            organization_id=user.organization_id,
            timestamp=now - timedelta(seconds=index),
            details={"system_prompt_hash": prompt_hash},
        )
        for index, prompt_hash in enumerate([_HASH_A, _HASH_A, _HASH_B, None])
    )
    await db.flush()
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: user
    application.dependency_overrides[get_db] = lambda: db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        statuses = {}
        for role in ("member", "auditor", "owner"):
            user.role = role
            statuses[role] = (
                await client.get("/api/v1/management/prompt-versions")
            ).status_code
        filtered = await client.get(
            "/api/v1/management/requests", params={"system_prompt_hash": _HASH_A}
        )
        exported = await client.get(
            "/api/v1/management/requests/export",
            params={"system_prompt_hash": _HASH_B},
        )
        malformed = [
            (
                await client.get(
                    f"/api/v1/management/{path}", params={"system_prompt_hash": value}
                )
            ).status_code
            for path in ("requests", "requests/export")
            for value in ("abc", _HASH_A.upper(), _HASH_A + "0")
        ]

    assert statuses == {"member": 403, "auditor": 200, "owner": 200}
    assert filtered.json()["total"] == 2
    assert {item["system_prompt_hash"] for item in filtered.json()["items"]} == {
        _HASH_A
    }
    assert len(list(csv.DictReader(io.StringIO(exported.text.lstrip("﻿"))))) == 1
    assert malformed == [422] * 6


@pytest.mark.asyncio
async def test_requests_filter_by_api_key_without_widening_member_scope(
    db, test_user_with_org, test_api_key, test_tier
) -> None:
    user = test_user_with_org
    colleague = User(
        id=uuid4(),
        organization_id=user.organization_id,
        email=f"colleague-{uuid4().hex}@example.com",
        role="member",
        is_active=True,
        is_verified=True,
    )
    db.add(colleague)
    await db.flush()
    other_key = ApiKey(
        id=uuid4(),
        user_id=colleague.id,
        organization_id=user.organization_id,
        key_hash=uuid4().hex,
        prefix="sk-shim-other",
        name="Colleague key",
        tier=test_tier,
        is_active=True,
    )
    db.add(other_key)
    await db.flush()
    now = datetime.now(timezone.utc)
    db.add_all(
        RequestLog(
            request_id=f"req_key_{uuid4().hex}",
            api_key_id=key_id,
            organization_id=user.organization_id,
            timestamp=now - timedelta(seconds=index),
        )
        for index, key_id in enumerate([test_api_key.id, other_key.id, other_key.id])
    )
    await db.flush()
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: user
    application.dependency_overrides[get_db] = lambda: db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        user.role = "owner"
        listed = await client.get(
            "/api/v1/management/requests", params={"api_key_id": str(other_key.id)}
        )
        exported = await client.get(
            "/api/v1/management/requests/export",
            params={"api_key_id": str(test_api_key.id)},
        )
        user.role = "member"
        widened = await client.get(
            "/api/v1/management/requests", params={"api_key_id": str(other_key.id)}
        )
        malformed = await client.get(
            "/api/v1/management/requests", params={"api_key_id": "not-a-uuid"}
        )

    assert listed.json()["total"] == 2
    assert listed.json()["summary"]["requests"] == 2
    assert len(list(csv.DictReader(io.StringIO(exported.text.lstrip("\ufeff"))))) == 1
    assert widened.json()["total"] == 0
    assert malformed.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("path", "param"),
    [
        (path, param)
        for path in (
            "/api/v1/management/requests",
            "/api/v1/management/requests/export",
        )
        for param in ("model", "request_id", "tag", "cost_center", "attempt_group_id")
    ],
)
async def test_request_text_filters_refuse_a_nul_character(path, param) -> None:
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: (
        SimpleNamespace(id=uuid4(), organization_id=uuid4(), role="owner")
    )
    application.dependency_overrides[get_db] = lambda: None

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        response = await client.get(path, params={param: "a\x00b"})

    assert response.status_code == 422


@pytest.mark.asyncio
async def test_requests_filter_by_task_id_within_the_tenant_and_member_scope(
    db, test_user_with_org, test_api_key, test_tier
) -> None:
    user = test_user_with_org
    colleague = User(
        id=uuid4(),
        organization_id=user.organization_id,
        email=f"colleague-{uuid4().hex}@example.com",
        role="member",
        is_active=True,
        is_verified=True,
    )
    other_tenant = Organization(
        id=uuid4(), name="Other", slug=f"other-{uuid4().hex}", tier="enterprise"
    )
    db.add_all([colleague, other_tenant])
    await db.flush()
    stranger = User(
        id=uuid4(),
        organization_id=other_tenant.id,
        email=f"stranger-{uuid4().hex}@example.com",
        role="owner",
        is_active=True,
        is_verified=True,
    )
    db.add(stranger)
    await db.flush()
    keys = [
        ApiKey(
            id=uuid4(),
            user_id=owner_id,
            organization_id=organization_id,
            key_hash=uuid4().hex,
            prefix=f"sk-shim-task{index}",
            name=f"Task key {index}",
            tier=test_tier,
            is_active=True,
        )
        for index, (owner_id, organization_id) in enumerate(
            [(colleague.id, user.organization_id), (stranger.id, other_tenant.id)]
        )
    ]
    db.add_all(keys)
    await db.flush()
    now = datetime.now(timezone.utc)
    db.add_all(
        RequestLog(
            request_id=f"req_task_{uuid4().hex}",
            api_key_id=key_id,
            organization_id=organization_id,
            timestamp=now - timedelta(seconds=index),
            details={"task_id": task_id} if task_id else {},
            tags=["agent"],
        )
        for index, (key_id, organization_id, task_id) in enumerate(
            [
                (test_api_key.id, user.organization_id, "agent-run.1"),
                (keys[0].id, user.organization_id, "agent-run.1"),
                (test_api_key.id, user.organization_id, "agent-run.10"),
                (test_api_key.id, user.organization_id, None),
                (keys[1].id, other_tenant.id, "agent-run.1"),
            ]
        )
    )
    await db.flush()
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: user
    application.dependency_overrides[get_db] = lambda: db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        user.role = "owner"
        listed = await client.get(
            "/api/v1/management/requests", params={"task_id": "agent-run.1"}
        )
        everything = await client.get("/api/v1/management/requests")
        exported = await client.get(
            "/api/v1/management/requests/export", params={"task_id": "agent-run.10"}
        )
        user.role = "member"
        scoped = await client.get(
            "/api/v1/management/requests", params={"task_id": "agent-run.1"}
        )
        malformed = [
            (
                await client.get(
                    f"/api/v1/management/{path}", params={"task_id": value}
                )
            ).status_code
            for path in ("requests", "requests/export")
            for value in ("-agent", "agent run", "a" * 129)
        ]

    assert listed.json()["total"] == 2
    assert {item["task_id"] for item in listed.json()["items"]} == {"agent-run.1"}
    assert sorted(str(item["task_id"]) for item in everything.json()["items"]) == [
        "None",
        "agent-run.1",
        "agent-run.1",
        "agent-run.10",
    ]
    rows = list(csv.DictReader(io.StringIO(exported.text.lstrip("\ufeff"))))
    assert [row["task_id"] for row in rows] == ["agent-run.10"]
    header = list(rows[0])
    assert header.index("task_id") == header.index("tags") + 1
    assert scoped.json()["total"] == 1
    assert malformed == [422] * 6


def _analysed_lifecycle(organization_id, request_id: str, api_key_id, analysis):
    return RequestLifecycle(
        request_id=request_id,
        organization_id=organization_id,
        actor_type="api_key" if api_key_id else "internal",
        api_key_id=api_key_id,
        source_endpoint="chat.completions",
        status="completed",
        requested_model="gpt-5-mini",
        stream=False,
        started_at=datetime.now(timezone.utc),
        lifecycle_metadata={"response_analysis": analysis} if analysis else {},
    )


@pytest.mark.asyncio
async def test_requests_filter_by_outcome_and_text_refusal(
    db, test_user_with_org, test_api_key, test_tier
) -> None:
    user = test_user_with_org
    colleague = User(
        id=uuid4(),
        organization_id=user.organization_id,
        email=f"colleague-{uuid4().hex}@example.com",
        role="member",
        is_active=True,
        is_verified=True,
    )
    other = Organization(id=uuid4(), name="Other", slug=f"outcome-{uuid4().hex}")
    db.add_all([colleague, other])
    await db.flush()
    colleague_key = ApiKey(
        id=uuid4(),
        user_id=colleague.id,
        organization_id=user.organization_id,
        key_hash=uuid4().hex,
        prefix="sk-shim-coll",
        tier=test_tier,
        is_active=True,
    )
    db.add(colleague_key)
    await db.flush()
    seeded = [
        (test_api_key, "complete", "completed", ["support"]),
        (test_api_key, "truncated", "completed", ["support"]),
        (test_api_key, "truncated", "completed", []),
        (test_api_key, "empty", "completed", []),
        (test_api_key, "refused", "completed", []),
        (test_api_key, "filtered", "completed", []),
        (test_api_key, None, "failed", []),
        (colleague_key, "truncated", "completed", []),
    ]
    ids = [f"req_outcome_{uuid4().hex}" for _ in seeded]
    now = datetime.now(timezone.utc)
    db.add_all(
        RequestLog(
            request_id=request_id,
            api_key_id=key.id,
            organization_id=user.organization_id,
            timestamp=now - timedelta(seconds=index),
            tags=tags,
            details={"lifecycle_status": status}
            | ({"completion_outcome": outcome} if outcome else {}),
        )
        for index, (request_id, (key, outcome, status, tags)) in enumerate(
            zip(ids, seeded, strict=True)
        )
    )
    tenant = user.organization_id
    db.add_all(
        [
            _analysed_lifecycle(
                tenant, ids[0], test_api_key.id, {"refusal": {"soft_refusal": True}}
            ),
            _analysed_lifecycle(
                tenant, ids[1], test_api_key.id, {"refusal": {"soft_refusal": False}}
            ),
            _analysed_lifecycle(tenant, ids[2], test_api_key.id, None),
            # A colleague's text refusal: a member never sees it.
            _analysed_lifecycle(
                tenant, ids[7], colleague_key.id, {"refusal": {"soft_refusal": True}}
            ),
            # Another tenant's analysed row sharing a request id never matches.
            _analysed_lifecycle(
                other.id, ids[3], None, {"refusal": {"soft_refusal": True}}
            ),
        ]
    )
    await db.flush()
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: user
    application.dependency_overrides[get_db] = lambda: db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:

        async def listed(**params):
            response = await client.get("/api/v1/management/requests", params=params)
            assert response.status_code == 200, response.text
            return response.json()

        async def exported(**params) -> list[dict[str, str]]:
            response = await client.get(
                "/api/v1/management/requests/export", params=params
            )
            return list(csv.DictReader(io.StringIO(response.text.lstrip("﻿"))))

        user.role = "owner"
        everything = await listed()
        by_outcome = {
            outcome: await listed(completion_outcome=outcome)
            for outcome in (
                "complete",
                "truncated",
                "empty",
                "refused",
                "filtered",
                "none",
            )
        }
        truncated_csv = await exported(completion_outcome="truncated")
        combined = (
            (await listed(completion_outcome="truncated", tag="support"))["total"],
            (await listed(completion_outcome="truncated", status="completed"))["total"],
            (await listed(completion_outcome="none", status="failed"))["total"],
        )
        invalid = [
            (
                await client.get(
                    f"/api/v1/management/{path}", params={"completion_outcome": value}
                )
            ).status_code
            for path in ("requests", "requests/export")
            for value in ("partial", "None", "")
        ]
        soft = {
            value: [
                item["request_id"]
                for item in (await listed(soft_refusal=value))["items"]
            ]
            for value in ("true", "false")
        }
        soft_csv = await exported(soft_refusal="true")
        user.role = "member"
        member = await listed(completion_outcome="truncated")
        member_soft = await listed(soft_refusal="true")
        member_soft_csv = await exported(soft_refusal="true")

    counts = everything["summary"]["outcome_counts"]
    assert counts == {
        "complete": 1,
        "truncated": 3,
        "empty": 1,
        "refused": 1,
        "filtered": 1,
        "none": 1,
    }
    assert sum(counts.values()) == everything["summary"]["requests"] == 8
    for outcome, page in by_outcome.items():
        assert page["total"] == counts[outcome]
        assert page["summary"]["outcome_counts"] == {
            name: counts[outcome] if name == outcome else 0 for name in counts
        }
        assert {item["completion_outcome"] for item in page["items"]} == {
            None if outcome == "none" else outcome
        }
    assert {row["request_id"] for row in truncated_csv} == {ids[1], ids[2], ids[7]}
    assert combined == (1, 3, 1)
    assert invalid == [422] * 6
    assert soft == {"true": [ids[0], ids[7]], "false": [ids[1]]}
    assert [row["request_id"] for row in soft_csv] == [ids[0], ids[7]]
    assert [item["request_id"] for item in member_soft["items"]] == [ids[0]]
    assert member_soft["summary"]["requests"] == 1
    assert [row["request_id"] for row in member_soft_csv] == [ids[0]]
    assert {item["request_id"] for item in member["items"]} == {ids[1], ids[2]}
    assert member["summary"]["outcome_counts"]["truncated"] == 2


@pytest.mark.asyncio
async def test_model_retirements_list_who_uses_a_retiring_model(
    db, test_user_with_org, test_api_key, test_tier, tmp_path, monkeypatch
) -> None:
    from shim_enterprise.tenants.models import ModelDeployment, ProviderSecret

    user = test_user_with_org
    tenant = user.organization_id
    today = datetime.now(timezone.utc).date()
    dates = tmp_path / "dates.json"
    entry = {
        "source": "https://developers.openai.com/api/docs/deprecations",
        "checked_on": "2026-10-11",
    }
    dates.write_text(
        json.dumps(
            {
                "format": "shim.model.lifecycle",
                "version": 1,
                "models": {
                    "openai": {
                        "gpt-4": {
                            **entry,
                            "retires_on": str(today + timedelta(days=10)),
                            "replacement": "gpt-5.6-sol",
                        },
                        "gpt-4.1": {
                            **entry,
                            "retires_on": str(today + timedelta(days=400)),
                        },
                    },
                    "registry": {
                        "internal-llm": {
                            **entry,
                            "retires_on": str(today + timedelta(days=20)),
                        }
                    },
                },
            }
        )
    )
    monkeypatch.setattr(
        management.deployments.settings, "SHIM_MODEL_LIFECYCLE_FILE", dates
    )
    other = Organization(id=uuid4(), name="Other", slug=f"retire-{uuid4().hex}")
    db.add(other)
    await db.flush()
    second = ApiKey(
        id=uuid4(),
        user_id=user.id,
        organization_id=tenant,
        key_hash=uuid4().hex,
        prefix="sk-shim-ret",
        name="batch",
        tier=test_tier,
        is_active=True,
    )
    secret = ProviderSecret(
        id=uuid4(),
        organization_id=tenant,
        provider="openai",
        secret_ref=f"reference-{uuid4().hex}",
        secret_backend="fernet",
        secret_version="v2",
        masked_key="masked",
    )
    db.add_all([second, secret])
    await db.flush()
    db.add_all(
        ModelDeployment(
            organization_id=tenant,
            alias=alias,
            provider="openai",
            upstream_model=upstream,
            base_url="https://a.internal/v1",
            provider_secret_id=secret.id,
            timeout_seconds=5,
            deployment_kind="internal",
            declared_version="v1",
            owner="Platform",
        )
        for alias, upstream in (("internal-llm", "llama"), ("cloud-gpt4", "gpt-4"))
    )
    team = uuid4()
    now = datetime.now(timezone.utc)

    def row(organization_id, key, model, *, age=timedelta(hours=1), **metadata):
        return RequestLifecycle(
            request_id=f"req_retire_{uuid4().hex}",
            organization_id=organization_id,
            actor_type="api_key" if key else "internal",
            api_key_id=key.id if key else None,
            source_endpoint="chat.completions",
            status="completed",
            provider="openai",
            requested_model=model,
            stream=False,
            started_at=now - age,
            lifecycle_metadata=metadata,
        )

    db.add_all(
        [
            row(tenant, test_api_key, "gpt-4", tags=["support"]),
            row(tenant, test_api_key, "gpt-4", tags=["support"]),
            # Caller text counts under the entry it matched, never as its own item.
            row(tenant, test_api_key, "gpt-4-anything-goes"),
            row(tenant, second, "gpt-4", team_id=str(team), tags=["support", "batch"]),
            row(tenant, test_api_key, "internal-llm"),
            row(tenant, test_api_key, "gpt-4.1"),
            row(tenant, test_api_key, "gpt-5.6-luna"),
            row(tenant, test_api_key, "gpt-4", age=timedelta(days=40)),
            row(other.id, None, "gpt-4"),
        ]
    )
    await db.flush()
    statements: list[str] = []
    read: list[object] = []

    def listener(*args) -> None:
        statements.append(args[2])
        if "FROM request_lifecycle" in args[2]:
            read.append(args[3])

    event.listen(db.bind.sync_engine, "before_cursor_execute", listener)
    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: user
    application.dependency_overrides[get_db] = lambda: db

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application), base_url="http://test"
        ) as client:
            user.role = "owner"
            soon = await client.get("/api/v1/management/model-retirements")
            later = await client.get(
                "/api/v1/management/model-retirements", params={"days": 730}
            )
            bounds = [
                (
                    await client.get(
                        "/api/v1/management/model-retirements", params={"days": days}
                    )
                ).status_code
                for days in (0, 731)
            ]
            monkeypatch.setattr(management.deployments, "_AFFECTED_LIMIT", 1)
            capped = await client.get("/api/v1/management/model-retirements")
            user.role = "member"
            member = await client.get("/api/v1/management/model-retirements")
    finally:
        event.remove(db.bind.sync_engine, "before_cursor_execute", listener)

    assert soon.status_code == 200, soon.text
    items = soon.json()
    assert [(item["provider"], item["model"]) for item in items] == [
        ("openai", "gpt-4"),
        ("registry", "internal-llm"),
    ]
    gpt4, internal = items
    assert (gpt4["retires_on"], gpt4["replacement"]) == (
        str(today + timedelta(days=10)),
        "gpt-5.6-sol",
    )
    assert [
        (key["id"], key["name"], key["requests"])
        for key in gpt4["affected"]["api_keys"]
    ] == [(str(test_api_key.id), test_api_key.name, 3), (str(second.id), "batch", 1)]
    assert gpt4["affected"]["teams"] == [{"id": str(team), "requests": 1}]
    assert gpt4["affected"]["tags"] == [
        {"tag": "support", "requests": 3},
        {"tag": "batch", "requests": 1},
    ]
    assert gpt4["affected"]["aliases"] == ["cloud-gpt4"]
    assert [key["requests"] for key in internal["affected"]["api_keys"]] == [1]
    assert internal["affected"]["aliases"] == ["internal-llm"]
    assert [item["model"] for item in later.json()] == [
        "gpt-4",
        "internal-llm",
        "gpt-4.1",
    ]
    assert bounds == [422, 422]
    assert member.status_code == 403
    assert any("l.started_at >= " in statement for statement in statements)
    # Usage is read only for models retiring within the window, and lists are capped.
    soon_names, later_names = (
        next(value for value in parameters if isinstance(value, list))
        for parameters in read[:2]
    )
    assert "gpt-4" in soon_names and "gpt-4.1" not in soon_names
    assert "gpt-4.1" in later_names
    [capped_gpt4, _] = capped.json()
    assert [key["requests"] for key in capped_gpt4["affected"]["api_keys"]] == [3]
    assert [tag["tag"] for tag in capped_gpt4["affected"]["tags"]] == ["support"]


@pytest.mark.asyncio
async def test_an_embeddings_relaxation_is_stored_and_recorded_by_type(
    db, test_user_with_org, audit_events
) -> None:
    from sqlalchemy import text

    user = test_user_with_org
    user.role = "admin"
    tenant_id = user.organization_id
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(cache=None)))
    # The column default, as a row written before this setting existed reads it.
    await db.execute(
        text(
            "INSERT INTO organization_pii_configs (id, organization_id) "
            "VALUES (gen_random_uuid(), :tenant) ON CONFLICT DO NOTHING"
        ),
        {"tenant": tenant_id},
    )
    default = management.configuration.PrivacySettings.model_validate(
        await management.configuration.get_privacy_settings(user, db)
    )

    async def relaxations() -> list[list[str]]:
        return [
            event["extra"]["relaxed"]
            for event in await audit_events(tenant_id)
            if event["endpoint"] == "tenant.privacy_protection_relaxed"
        ]

    added = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(
                embeddings_monitor_types=["TR_NATIONAL_ID", "IBAN_CODE"]
            ),
            request,
            user,
            db,
        )
    )
    after_adding = await relaxations()
    removed = management.configuration.PrivacySettings.model_validate(
        await management.configuration.update_privacy_settings(
            management.configuration.PrivacyPatch(
                embeddings_monitor_types=["IBAN_CODE"]
            ),
            request,
            user,
            db,
        )
    )

    assert default.embeddings_monitor_types == []
    assert added.embeddings_monitor_types == ["IBAN_CODE", "TR_NATIONAL_ID"]
    assert added.effective_actions["TR_NATIONAL_ID"] == "mask", "chat is unchanged"
    assert after_adding == [
        [
            "embeddings_monitor_types.IBAN_CODE",
            "embeddings_monitor_types.TR_NATIONAL_ID",
        ]
    ]
    assert removed.embeddings_monitor_types == ["IBAN_CODE"]
    assert await relaxations() == after_adding, "removing a type is no relaxation"
    with pytest.raises(ValidationError, match="unknown entity type"):
        management.configuration.PrivacyPatch(embeddings_monitor_types=["NOT_A_TYPE"])
    with pytest.raises(ValidationError, match="must not be null"):
        management.configuration.PrivacyPatch.model_validate(
            {"embeddings_monitor_types": None}
        )


_ENTRA = {
    "tenant_id": "contoso.onmicrosoft.com",
    "client_id": "00000000-0000-0000-0000-0000000000a1",
    "client_secret": "entra-secret-value",
}


def _entra_row(**fields: object) -> SimpleNamespace:
    return SimpleNamespace(
        **{
            "id": uuid4(),
            "organization_id": uuid4(),
            "provider": "azure_entra",
            "aws_role_arn": None,
            "name": "Azure",
            "monthly_limit_usd": None,
            "secret_ref": "fernet:v2:entra",
            "secret_backend": "fernet",
            "secret_version": "v2",
            "masked_key": "entra:000...00a1",
            "verified_at": datetime.now(timezone.utc),
            "created_at": datetime.now(timezone.utc),
            **fields,
        }
    )


@pytest.mark.asyncio
async def test_an_entra_secret_is_stored_as_canonical_json_and_never_shown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tenant_id = uuid4()
    store = SimpleNamespace(put_secret=AsyncMock(return_value="fernet:v2:stored"))
    session = SimpleNamespace(
        add=lambda _row: None,
        flush=AsyncMock(),
        commit=AsyncMock(),
        refresh=AsyncMock(),
    )
    audit = AsyncMock()
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)
    monkeypatch.setattr(management.providers, "_audit", audit)

    row = await management.providers.create_provider_secret(
        management.providers.ProviderSecretInput(
            provider="azure_entra", azure_entra=_ENTRA
        ),
        SimpleNamespace(organization_id=tenant_id, is_verified=True),
        session,
    )

    stored = json.dumps(
        {**_ENTRA, "scope": "https://cognitiveservices.azure.com/.default"},
        sort_keys=True,
        separators=(",", ":"),
    )
    store.put_secret.assert_awaited_once_with(
        TenantId(tenant_id),
        "provider:openai:azure-entra-client",
        stored,
        {"provider": "azure_entra"},
    )
    assert (row.provider, row.masked_key) == ("azure_entra", "entra:000...00a1")
    row.id, row.created_at = uuid4(), datetime.now(timezone.utc)
    shown = management.providers.ProviderSecretView.model_validate(
        row
    ).model_dump_json()
    details = audit.await_args.kwargs["details"]
    assert details["provider"] == "azure_entra"
    for text in (shown, json.dumps(details, default=str)):
        assert "entra-secret-value" not in text and "contoso" not in text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body",
    [
        {"provider": "azure_entra", "key": "sk-live-secret-value-1"},
        {"provider": "openai", "azure_entra": _ENTRA},
    ],
)
async def test_a_refused_body_is_never_echoed_back(
    db, test_user_with_org, body
) -> None:
    from fastapi.exceptions import RequestValidationError

    from shim.gateway.api.errors import gateway_exception_handler

    application = FastAPI()
    application.include_router(management_router, prefix="/api/v1")
    application.add_exception_handler(RequestValidationError, gateway_exception_handler)
    application.dependency_overrides[enterprise_deps.get_current_user] = lambda: (
        test_user_with_org
    )
    application.dependency_overrides[get_db] = lambda: db
    test_user_with_org.role = "owner"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application), base_url="http://test"
    ) as client:
        response = await client.post("/api/v1/management/providers", json=body)

    assert response.status_code == 422
    for secret in ("sk-live-secret-value-1", "entra-secret-value", "contoso"):
        assert secret not in response.text


@pytest.mark.parametrize(
    "fields",
    [
        {"provider": "openai"},
        {"provider": "openai", "key": "provider-api-key", "azure_entra": _ENTRA},
        {"provider": "azure_entra"},
        {"provider": "azure_entra", "azure_entra": _ENTRA, "key": "provider-api-key"},
        {"provider": "anthropic", "azure_entra": _ENTRA},
        {"provider": "azure_entra", "azure_entra": {**_ENTRA, "client_id": "app"}},
    ],
)
def test_a_provider_secret_needs_exactly_the_field_of_its_kind(fields) -> None:
    with pytest.raises(ValidationError):
        management.providers.ProviderSecretInput.model_validate(fields)


@pytest.mark.asyncio
async def test_an_entra_rotation_replaces_all_four_and_a_kind_never_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from fastapi import HTTPException

    row = _entra_row()
    store = SimpleNamespace(
        rotate_secret=AsyncMock(return_value="fernet:v2:rotated"),
        delete_secret=AsyncMock(),
    )
    audit = AsyncMock()
    monkeypatch.setattr(
        management.providers, "_owned_provider_secret", AsyncMock(return_value=row)
    )
    monkeypatch.setattr(management.providers, "_audit", audit)
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)
    user = SimpleNamespace(organization_id=row.organization_id)
    session = SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock())
    rotated = {**_ENTRA, "client_id": "00000000-0000-0000-0000-0000000000b2"}

    await management.providers.update_provider_secret(
        row.id,
        management.providers.ProviderSecretPatch(
            azure_entra={**rotated, "scope": "https://ai.azure.com/.default"}
        ),
        user,
        session,
    )

    assert json.loads(store.rotate_secret.await_args.args[2]) == {
        **rotated,
        "scope": "https://ai.azure.com/.default",
    }
    assert store.rotate_secret.await_args.kwargs == {
        "expected_purpose": "provider:openai:azure-entra-client"
    }
    assert (row.masked_key, row.verified_at) == ("entra:000...00b2", None)
    assert audit.await_args.kwargs["details"]["key_rotated"] is True
    for patch, provider in [
        (
            management.providers.ProviderSecretPatch(key="provider-api-key"),
            "azure_entra",
        ),
        (management.providers.ProviderSecretPatch(azure_entra=_ENTRA), "openai"),
    ]:
        row.provider = provider
        with pytest.raises(HTTPException) as error:
            await management.providers.update_provider_secret(
                row.id, patch, user, session
            )
        assert error.value.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        (
            httpx.Response(
                200,
                json={"access_token": "t", "token_type": "Bearer", "expires_in": 3600},
            ),
            200,
        ),
        (httpx.Response(400, json={"error": "invalid_client"}), 400),
        (httpx.Response(500), 503),
    ],
)
async def test_an_entra_secret_is_verified_by_a_fresh_token(
    monkeypatch: pytest.MonkeyPatch, answer: httpx.Response, outcome: int
) -> None:
    from fastapi import HTTPException

    row = _entra_row(verified_at=None)
    store = SimpleNamespace(
        get_secret=AsyncMock(
            return_value=json.dumps(
                {**_ENTRA, "scope": "https://cognitiveservices.azure.com/.default"}
            )
        )
    )
    audit = AsyncMock()
    monkeypatch.setattr(
        management.providers, "_owned_provider_secret", AsyncMock(return_value=row)
    )
    monkeypatch.setattr(management.providers, "_audit", audit)
    monkeypatch.setattr(management.providers, "get_secret_store", lambda: store)
    monkeypatch.setattr(management._common, "get_secret_store", lambda: store)
    monkeypatch.setattr(
        management.providers.settings, "SHIM_AZURE_AUTHORITY_HOST", "https://login.test"
    )
    seen = []

    def entra(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return answer

    async with httpx.AsyncClient(transport=httpx.MockTransport(entra)) as client:
        request = SimpleNamespace(
            app=SimpleNamespace(state=SimpleNamespace(http_client=client))
        )
        session = SimpleNamespace(commit=AsyncMock(), refresh=AsyncMock())
        if outcome == 200:
            await management.providers.verify_provider_secret(
                row.id,
                request,
                SimpleNamespace(organization_id=row.organization_id),
                session,
            )
        else:
            with pytest.raises(HTTPException) as error:
                await management.providers.verify_provider_secret(
                    row.id,
                    request,
                    SimpleNamespace(organization_id=row.organization_id),
                    session,
                )
            assert error.value.status_code == outcome

    assert seen == ["https://login.test/contoso.onmicrosoft.com/oauth2/v2.0/token"]
    assert (row.verified_at is not None) is (outcome == 200)
    actions = [call.args[2] for call in audit.await_args_list]
    assert (
        actions
        == {
            200: ["tenant.provider_secret_verified"],
            400: ["tenant.provider_secret_rejected"],
            503: [],
        }[outcome]
    )


async def _archive_tenant(db) -> dict:
    from shim_enterprise.tenants.models import Team, TeamMembership

    organization = Organization(
        id=uuid4(), name="Archive", slug=f"archive-{uuid4().hex}", tier="enterprise"
    )
    db.add(organization)
    await db.flush()
    users = {
        name: User(
            id=uuid4(),
            organization_id=organization.id,
            email=f"archive-{name}-{uuid4().hex}@example.com",
            role=role,
            kind=kind,
            is_active=True,
            is_verified=True,
        )
        for name, role, kind in (
            ("owner", "owner", "human"),
            ("admin", "admin", "human"),
            ("member", "member", "human"),
            ("other_member", "member", "human"),
            ("auditor", "auditor", "human"),
            ("team_admin", "member", "human"),
            ("service", "admin", "service"),
        )
    }
    team = Team(id=uuid4(), organization_id=organization.id, name="risk")
    db.add_all([*users.values(), team])
    await db.flush()
    db.add(
        TeamMembership(
            organization_id=organization.id,
            team_id=team.id,
            user_id=users["team_admin"].id,
            role="team_admin",
        )
    )
    keys = {
        name: ApiKey(
            id=uuid4(),
            organization_id=organization.id,
            user_id=users[name].id,
            key_hash=uuid4().hex,
            prefix="sk-shim-arc",
            name=name,
            tier="enterprise",
            is_active=True,
        )
        for name in ("member", "other_member")
    }
    db.add_all(keys.values())
    await db.flush()
    return {"organization": organization, "keys": keys, **users}


async def _archived_request(db, tenant, key: str, monkeypatch, *, expires_in=None):
    from cryptography.fernet import Fernet

    from shim_enterprise.archive.models import RequestArchive
    from shim_enterprise.core.config import settings

    secret = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", secret)
    cipher = Fernet(secret.encode())
    masked = {
        "messages": [{"role": "user", "content": "kimlik <TR_NATIONAL_ID_ff8d9819>"}]
    }
    row = RequestArchive(
        organization_id=tenant["organization"].id,
        request_id=f"req_arc_{uuid4().hex}",
        api_key_id=tenant["keys"][key].id,
        protocol="chat",
        model="gpt-5-nano",
        matched=[
            {"kind": "entity", "id": "TR_NATIONAL_ID", "action": "mask", "count": 1}
        ],
        masked_payload=cipher.encrypt(json.dumps(masked).encode()),
        edit_map=cipher.encrypt(
            json.dumps({"<TR_NATIONAL_ID_ff8d9819>": "10000000146"}).encode()
        ),
        size_bytes=80,
        expires_at=datetime.now(timezone.utc) + (expires_in or timedelta(days=90)),
    )
    db.add(row)
    await db.flush()
    return row


async def _archive_call(
    db, user, method: str, path: str, body: dict | None = None, **params
) -> httpx.Response:
    await db.flush()
    app = FastAPI()
    app.include_router(management_router, prefix="/api/v1")
    app.dependency_overrides[enterprise_deps.get_current_user] = lambda: user
    app.dependency_overrides[get_db] = lambda: db
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://test",
    ) as client:
        return await client.request(
            method, f"/api/v1/management{path}", params=params, json=body
        )


@pytest.mark.asyncio
async def test_an_admin_opens_archived_content_after_the_opening_is_recorded(
    db, audit_events, monkeypatch
) -> None:
    tenant = await _archive_tenant(db)
    row = await _archived_request(db, tenant, "member", monkeypatch)

    owner = await _archive_call(
        db, tenant["owner"], "GET", f"/requests/{row.request_id}/content"
    )
    admin = await _archive_call(
        db, tenant["admin"], "GET", f"/requests/{row.request_id}/content"
    )

    body = admin.json()
    assert owner.status_code == admin.status_code == 200
    assert admin.headers["cache-control"] == "no-store"
    assert body["original_payload"] == {
        "messages": [{"role": "user", "content": "kimlik 10000000146"}]
    }
    assert "10000000146" not in json.dumps(body["masked_payload"])
    assert body["replacements"] == [
        {"placeholder": "<TR_NATIONAL_ID_ff8d9819>", "original": "10000000146"}
    ]
    assert body["matched"][0]["id"] == "TR_NATIONAL_ID"
    openings = [
        (event["actor"], event["extra"])
        for event in await audit_events(tenant["organization"].id)
        if event["endpoint"] == "tenant.request_content_opened"
    ]
    assert [actor for actor, _ in openings] == [
        str(tenant["owner"].id),
        str(tenant["admin"].id),
    ]
    assert openings[0][1] == {
        "subject_id": row.request_id,
        "api_key_id": str(tenant["keys"]["member"].id),
        "actor_type": "user_jwt",
    }


@pytest.mark.asyncio
async def test_archived_content_is_refused_to_everyone_else(db, monkeypatch) -> None:
    tenant = await _archive_tenant(db)
    other = await _archive_tenant(db)
    row = await _archived_request(db, tenant, "member", monkeypatch)
    expired = await _archived_request(
        db, tenant, "member", monkeypatch, expires_in=-timedelta(seconds=1)
    )
    path = f"/requests/{row.request_id}/content"

    refused = {
        name: (await _archive_call(db, tenant[name], "GET", path)).status_code
        for name in ("auditor", "member", "team_admin", "service")
    }

    assert refused == dict.fromkeys(refused, 403)
    assert (await _archive_call(db, other["owner"], "GET", path)).status_code == 404
    assert (
        await _archive_call(
            db, tenant["owner"], "GET", f"/requests/{expired.request_id}/content"
        )
    ).status_code == 404


@pytest.mark.asyncio
async def test_no_content_without_a_committed_opening_or_with_another_key(
    db, monkeypatch
) -> None:
    from cryptography.fernet import Fernet

    from shim_enterprise.core.config import settings

    tenant = await _archive_tenant(db)
    row = await _archived_request(db, tenant, "member", monkeypatch)
    path = f"/requests/{row.request_id}/content"
    decrypted = AsyncMock()

    async def failed_commit() -> None:
        raise RuntimeError("commit failed")

    with monkeypatch.context() as patch:
        patch.setattr(db, "commit", failed_commit)
        patch.setattr(management.archive.asyncio, "to_thread", decrypted)
        lost = await _archive_call(db, tenant["owner"], "GET", path)
    monkeypatch.setattr(settings, "ENCRYPTION_KEY", Fernet.generate_key().decode())
    rotated = await _archive_call(db, tenant["owner"], "GET", path)

    assert lost.status_code == 500 and "10000000146" not in lost.text
    decrypted.assert_not_awaited()
    assert rotated.status_code == 410
    assert "current ENCRYPTION_KEY" in rotated.json()["detail"]


async def _opening(db, tenant, key: str, request_id: str, seq: int) -> None:
    from shim_enterprise.ai_act.models import AIActAuditLog

    db.add(
        AIActAuditLog(
            organization_id=tenant["organization"].id,
            seq=seq,
            event_type="management_action",
            request_id=f"management:{uuid4()}",
            actor=str(tenant["admin"].id),
            endpoint="tenant.request_content_opened",
            created_at=datetime.now(timezone.utc),
            prev_hash=uuid4().hex,
            row_hash=uuid4().hex,
            extra={
                "subject_id": request_id,
                "api_key_id": str(tenant["keys"][key].id),
                "actor_type": "user_jwt",
            },
        )
    )
    await db.flush()


@pytest.mark.asyncio
async def test_readers_see_every_opening_and_a_member_their_own_keys(db) -> None:
    tenant = await _archive_tenant(db)
    other = await _archive_tenant(db)
    await _opening(db, tenant, "member", "req_mine", 1)
    await _opening(db, tenant, "other_member", "req_theirs", 2)
    await _opening(db, other, "member", "req_elsewhere", 1)

    def ids(response: httpx.Response) -> set[str]:
        return {item["request_id"] for item in response.json()["items"]}

    read = {
        name: await _archive_call(db, tenant[name], "GET", "/request-archive/openings")
        for name in ("owner", "auditor", "member", "other_member")
    }
    too_long = await _archive_call(
        db,
        tenant["owner"],
        "GET",
        "/request-archive/openings",
        start=(datetime.now(timezone.utc) - timedelta(days=40)).isoformat(),
    )

    assert ids(read["owner"]) == ids(read["auditor"]) == {"req_mine", "req_theirs"}
    assert ids(read["member"]) == {"req_mine"}
    assert ids(read["other_member"]) == {"req_theirs"}
    assert read["owner"].json()["items"][0]["actor_user_id"] == str(tenant["admin"].id)
    assert too_long.status_code == 422


@pytest.mark.asyncio
async def test_the_owner_purges_only_their_archive_and_it_is_audited(
    db, audit_events, monkeypatch
) -> None:
    from shim_enterprise.archive.models import RequestArchive

    tenant = await _archive_tenant(db)
    other = await _archive_tenant(db)
    for _ in range(2):
        await _archived_request(db, tenant, "member", monkeypatch)
    kept = await _archived_request(db, other, "member", monkeypatch)

    refused = await _archive_call(db, tenant["admin"], "DELETE", "/request-archive")
    purged = await _archive_call(db, tenant["owner"], "DELETE", "/request-archive")

    assert refused.status_code == 403
    assert purged.json() == {"rows_deleted": 2}
    left = set(await db.scalars(select(RequestArchive.id)))
    assert kept.id in left
    assert [
        event["extra"]["rows"]
        for event in await audit_events(tenant["organization"].id)
        if event["endpoint"] == "tenant.request_archive_purged"
    ] == [2]


@pytest.mark.asyncio
async def test_archive_settings_merge_per_field_and_a_shorter_retention_moves_expiry(
    db, monkeypatch
) -> None:
    from shim_enterprise.core.config import settings

    monkeypatch.setattr(settings, "REQUEST_ARCHIVE_ENABLED", True)
    tenant = await _archive_tenant(db)
    row = await _archived_request(db, tenant, "member", monkeypatch)

    turned_on = await _archive_call(
        db,
        tenant["admin"],
        "PATCH",
        "/gateway-settings",
        {"request_archive": {"enabled": True}},
    )
    shortened = await _archive_call(
        db,
        tenant["admin"],
        "PATCH",
        "/gateway-settings",
        {"request_archive": {"retention_days": 30}},
    )
    too_long = await _archive_call(
        db,
        tenant["admin"],
        "PATCH",
        "/gateway-settings",
        {"request_archive": {"retention_days": 91}},
    )

    assert turned_on.json()["request_archive_state"] == "on"
    assert "request_archive" not in turned_on.json()["unavailable"]
    assert shortened.json()["settings"]["request_archive"] == {
        "enabled": True,
        "retention_days": 30,
    }
    assert too_long.status_code == 422
    await db.refresh(row)
    assert row.expires_at == row.created_at + timedelta(days=30)


def test_recommender_is_a_service_role_and_never_a_person_role() -> None:
    service = management.members.ServiceAccountInput(
        name="agent", role="recommender", expires_in_days=1
    )

    assert service.role == "recommender"
    for model, values in (
        (management.members.TeamRolePatch, {"role": "recommender"}),
        (
            management.members.TeamInviteInput,
            {"email": "new@example.com", "role": "recommender"},
        ),
    ):
        with pytest.raises(ValidationError):
            model.model_validate(values)
