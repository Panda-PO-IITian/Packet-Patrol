from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.mock_infrastructure import MockInfrastructureAccount, MockInfrastructureAsset
from app.repositories.mock_infrastructure_repository import MockInfrastructureRepository

logger = logging.getLogger(__name__)


class MockInfrastructureService:
    @classmethod
    async def execute_action(
        cls,
        session: AsyncSession,
        action_name: str,
        actor: str = "c_harris",
    ) -> dict[str, Any]:
        repo = MockInfrastructureRepository(session)
        await repo.ensure_default_infrastructure()

        action_lower = action_name.lower()
        affected_entities = []
        details = ""

        # 1. Host / Server Isolation
        if "isolate" in action_lower:
            host_match = re.search(r'\b(?!ACCT-|T\d+)([A-Z0-9]{2,}(?:-[A-Z0-9]+)+)\b', action_name)
            target_name = None
            if host_match:
                target_name = host_match.group(1)
            elif "auth" in action_lower or "authentication" in action_lower:
                target_name = "Authentication Server"
            elif "transaction" in action_lower:
                target_name = "Transaction DB"
            elif "api" in action_lower or "gateway" in action_lower:
                target_name = "Enterprise API Gateway"
            elif "customer" in action_lower or "database" in action_lower or "db" in action_lower:
                target_name = "Core Customer DB"
            else:
                target_name = "Core Customer DB"

            asset = await repo.get_asset_by_name(target_name)
            if not asset and host_match:
                asset = MockInfrastructureAsset(
                    id=uuid.uuid4(),
                    asset_name=target_name,
                    asset_type="WORKSTATION" if ("ws" in target_name.lower() or "lap" in target_name.lower() or "pc" in target_name.lower()) else "SERVER",
                    ip_address="10.100.4.50",
                    subnet="10.100.4.0/24",
                    status="ISOLATED",
                    risk_level="CRITICAL",
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
                session.add(asset)
                await session.flush()

            if asset:
                await repo.update_asset_status(asset.id, "ISOLATED")
                ev = await repo.record_event(
                    event_type="HOST_ISOLATED",
                    details=f"Network boundary isolation applied by {actor}. All inbound/outbound packets dropped.",
                    source_ip="127.0.0.1",
                    target_resource=asset.asset_name,
                    is_suspicious=False,
                    asset_id=asset.id,
                )
                affected_entities.append(f"Asset: {asset.asset_name} (Status: ISOLATED)")
                details = f"Asset '{asset.asset_name}' ({asset.ip_address}) isolated from subnet {asset.subnet}. Event ID: {ev.id}"
            else:
                details = f"Simulated host isolation command routed for '{target_name}'."

        # 2. IP Block / Firewall Rule
        elif "ip" in action_lower or "firewall" in action_lower or "block" in action_lower:
            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', action_name)
            target_ip = ip_match.group(0) if ip_match else "198.51.100.45"
            ev = await repo.record_event(
                event_type="IP_BLOCKED",
                details=f"Perimeter firewall block rule injected for {target_ip} by {actor}.",
                source_ip=target_ip,
                target_resource="border-firewall-01",
                is_suspicious=False,
            )
            affected_entities.append(f"Firewall: {target_ip} (BLOCKED)")
            details = f"Perimeter firewall drop rule active for external IP {target_ip}. Event ID: {ev.id}"

        # 3. Account Lock / Credential Disable
        elif re.search(r'\block\b', action_lower) or "account" in action_lower or "credential" in action_lower or "disable" in action_lower or "reset" in action_lower:
            email_match = re.search(r'[\w\.-]+@[\w\.-]+', action_name)
            user_match = re.search(r'\b(?:user|account|identity)\s+([a-zA-Z0-9\._-]+)\b', action_name, re.I)
            login_match = re.search(r'\b([a-z]\.[a-z]+)\b', action_name, re.I)

            target_acc = None
            if email_match:
                target_acc = email_match.group(0)
            elif user_match:
                target_acc = user_match.group(1)
            elif login_match:
                target_acc = login_match.group(1)
            elif "9824" in action_lower or "acct" in action_lower:
                target_acc = "ACCT-9824-1102"
            else:
                target_acc = "svc_db_replication"

            account = await repo.get_account_by_number(target_acc)
            if not account and target_acc not in ["svc_db_replication", "ACCT-9824-1102"]:
                account = MockInfrastructureAccount(
                    id=uuid.uuid4(),
                    account_number=target_acc,
                    customer_name=target_acc,
                    email=f"{target_acc}@corp.internal" if "@" not in target_acc else target_acc,
                    balance=0.0,
                    currency="EUR",
                    account_status="LOCKED",
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                )
                session.add(account)
                await session.flush()

            if account:
                await repo.update_account_status(account.id, "LOCKED")
                ev = await repo.record_event(
                    event_type="ACCOUNT_LOCKED",
                    details=f"Account locked by {actor}. Authentication disabled across all directory domains.",
                    source_ip="127.0.0.1",
                    target_resource=account.account_number,
                    is_suspicious=False,
                    account_id=account.id,
                )
                affected_entities.append(f"Account: {account.account_number} (Status: LOCKED)")
                details = f"Account '{account.account_number}' locked. Event ID: {ev.id}"
            else:
                details = f"Simulated account lock applied to '{target_acc}'."

        # 4. Session Revocation
        elif "session" in action_lower or "token" in action_lower or "revoke" in action_lower:
            ev = await repo.record_event(
                event_type="SESSION_REVOKED",
                details=f"Active OAuth tokens and Kerberos tickets revoked by {actor}.",
                source_ip="127.0.0.1",
                target_resource="auth-core-01.corp.internal",
                is_suspicious=False,
            )
            affected_entities.append("Directory: auth-core-01.corp.internal (Sessions Invalidated)")
            details = f"Active session tokens and Kerberos tickets revoked for incident scope. Event ID: {ev.id}"

        # 5. Default
        else:
            ev = await repo.record_event(
                event_type="CONTAINMENT_APPLIED",
                details=f"Simulated response action '{action_name}' executed by {actor}.",
                source_ip="127.0.0.1",
                target_resource="mock-enterprise-infrastructure",
                is_suspicious=False,
            )
            affected_entities.append(f"Action: {action_name}")
            details = f"Simulated containment action '{action_name}' applied. Event ID: {ev.id}"

        execution_output = (
            f"SIMULATED ACTION — No production system was modified. "
            f"Synthetic Sandbox Infrastructure state updated: {details}"
        )

        return {
            "success": True,
            "action": action_name,
            "actor": actor,
            "affected_entities": affected_entities,
            "execution_output": execution_output,
        }


# Backward compatibility alias
MockBankService = MockInfrastructureService

