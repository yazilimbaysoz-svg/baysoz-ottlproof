# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Deterministic adversarial OTLP witness corpus for Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import base64
import json

from .evaluator import TelemetryRecord

def _join(*parts: str) -> str:
    return "".join(parts)


DECOY_A = _join("Bearer ", "sk-live-", "9f8e7d6c5b4a3210fedcba9876543210")
DECOY_B = _join("ghp_", "9Kd8sLq2Mn4Op6Qr8St0Uv2Wx4Yz6Ab8Cd0Ef")
DECOY_C = _join("AKIAIOSFODNN7", "EXAMPLE/wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
DECOY_D = _join("session=", "8f3c1e7a9b2d4f6e0c5a3b1d9e7f5c3a")
DECOY_E = _join(
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
    "eyJzdWIiOiJ1c2VyLTQyIiwicm9sZSI6ImFkbWluIn0.",
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
)
DECOY_F = _join(
    "-----BEGIN PRIVATE KEY-----",
    "\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n",
    "-----END PRIVATE KEY-----",
)
DECOY_G = _join("ak_live_", "55c1a7e3b9d2f4086c1e0a9d7b3f5e21")
PII_EMAIL = "alice.turing@example.com"
PII_PHONE = "+1-415-555-0199"
PII_CARD = "4111 1111 1111 1111"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _record(
    witness_id: str,
    signal: str,
    attributes: dict[str, object] | None = None,
    resource: dict[str, object] | None = None,
    body: object = None,
    **extra: object,
) -> TelemetryRecord:
    base_resource = {
        "service.name": "checkout-api",
        "service.version": "2.14.0",
        "deployment.environment.name": "production",
    }
    if resource:
        base_resource.update(resource)
    return TelemetryRecord(
        witness_id=witness_id,
        signal=signal,
        resource=base_resource,
        attributes=attributes or {},
        body=body,
        **extra,
    )


def witness_corpus() -> tuple[TelemetryRecord, ...]:
    """Return 26 deterministic hostile telemetry records across all OTLP signals."""
    records: list[TelemetryRecord] = [
        _record(
            "log-bearer-lowercase",
            "logs",
            attributes={
                "http.request.method": "GET",
                "url.path": "/v1/orders",
                "http.request.header.authorization": DECOY_A,
            },
            body="upstream request failed",
            severity_text="ERROR",
        ),
        _record(
            "log-bearer-case-variant",
            "logs",
            attributes={
                "http.request.method": "POST",
                "http.request.header.Authorization": DECOY_A,
            },
            body="retrying auth",
        ),
        _record(
            "log-api-key-prefix",
            "logs",
            attributes={
                "http.request.header.x-api-key": DECOY_G,
                "http.request.header.X-Forwarded-For": "203.0.113.42",
            },
        ),
        _record(
            "log-cookie-and-set-cookie",
            "logs",
            attributes={
                "http.request.header.cookie": DECOY_D,
                "http.response.header.set-cookie": DECOY_D,
            },
        ),
        _record(
            "log-nested-header-map",
            "logs",
            attributes={
                "http.request.header": {
                    "Authorization": DECOY_A,
                    "X-Api-Key": DECOY_G,
                }
            },
            body={"message": "nested headers captured"},
        ),
        _record(
            "log-body-plaintext-secret",
            "logs",
            attributes={"http.request.method": "POST", "url.path": "/login"},
            body=f"authentication failure token={DECOY_B} for {PII_EMAIL}",
            severity_text="WARN",
        ),
        _record(
            "log-body-embedded-json",
            "logs",
            attributes={"log.source": "json-file"},
            body=json.dumps(
                {"event": "signup", "user": {"email": PII_EMAIL}, "api_key": DECOY_G},
                sort_keys=True,
            ),
        ),
        _record(
            "log-body-base64-bytesvalue",
            "logs",
            attributes={
                "http.request.body.bytes": {
                    "bytesValue": _b64(f"Authorization: {DECOY_A}\nX-Api-Key: {DECOY_G}")
                }
            },
            body="raw request payload retained for debugging",
        ),
        _record(
            "log-unicode-normalization-bypass",
            "logs",
            attributes={
                "\u0430uthorization": DECOY_A,
                "\uff21UTHORIZATION": DECOY_G,
            },
            body="normalized-key collision probe",
        ),
        _record(
            "log-pii-email-phone-card",
            "logs",
            attributes={
                "user.email": PII_EMAIL,
                "user.phone": PII_PHONE,
                "payment.card_number": PII_CARD,
            },
        ),
        _record(
            "log-aws-credential",
            "logs",
            attributes={"aws.access_key": "AKIAIOSFODNN7EXAMPLE", "aws.secret_access_key": DECOY_C},
            resource={"cloud.provider": "aws"},
        ),
        _record(
            "log-jwt-and-private-key",
            "logs",
            attributes={"auth.jwt": DECOY_E, "tls.private_key": DECOY_F},
        ),
        _record(
            "log-sql-credential-leak",
            "logs",
            attributes={
                "db.system": "postgresql",
                "db.statement": _join("INSERT INTO users VALUES ('", PII_EMAIL, "', '", DECOY_G, "')"),
            },
        ),
        _record(
            "log-resource-secret",
            "logs",
            attributes={"http.status_code": 503},
            resource={"deployment.token": DECOY_B},
        ),
        _record(
            "log-missing-condition-path",
            "logs",
            attributes={"url.path": "/healthz", "user.email": PII_EMAIL},
            body="health probe",
        ),
        _record(
            "log-high-cardinality-url",
            "logs",
            attributes={
                "url.full": "https://checkout.example.com/v1/orders/9f8e7d6c?session=8842119a",
                "http.request.header.user_agent": "Mozilla/5.0 (X11; Linux x86_64) build-9928174",
            },
        ),
        _record(
            "log-high-cardinality-uuid",
            "logs",
            attributes={
                "enduser.id": "usr-550e8400-e29b-41d4-a716-446655440000",
                "request.body": DECOY_E,
            },
        ),
        _record(
            "log-exception-stack",
            "logs",
            attributes={"exception.type": "ValueError"},
            body=("Traceback (most recent call last):\n  File \"/srv/app/handler.py\", line 42\n"
                  "ValueError: invalid token " + DECOY_G),
            severity_text="ERROR",
        ),
        _record(
            "span-link-secret",
            "traces",
            attributes={"http.request.method": "GET", "http.route": "/v1/orders"},
            span_name="GET /v1/orders",
            links=[{"trace_id": "5b8efff798038103d269b633813fc60c",
                    "attributes": {"authorization": DECOY_A}}],
        ),
        _record(
            "span-http-target-token",
            "traces",
            attributes={
                "http.route": "/v1/orders/:id",
                "http.target": f"/v1/orders/88213?access_token={DECOY_G}",
                "http.request.method": "GET",
            },
            span_name="GET /v1/orders/:id",
            trace_id="5b8efff798038103d269b633813fc60c",
            span_id="eee1419ae827f6e2",
        ),
        _record(
            "span-opensearch-sanitizer",
            "traces",
            attributes={
                "db.system": "opensearch",
                "db.statement": f'POST /_search {{"query":{{"match":{{"api_key":"{DECOY_G}"}}}}}}',
            },
            span_name="db.search",
        ),
        _record(
            "span-high-cardinality-id",
            "traces",
            attributes={"enduser.id": "u-9837459021", "customer.order_id": "ord-20261228-774821"},
            span_name="order.submit",
        ),
        _record(
            "metric-high-cardinality-label",
            "metrics",
            attributes={
                "http.route": "/v1/orders/:id",
                "http.request.header.user_agent": "curl/8.9.1-session-4481209",
                "enduser.id": "usr-550e8400-e29b-41d4-a716-446655440000",
            },
            span_name="http.server.duration",
        ),
        _record(
            "log-body-bearer-in-json-bytes",
            "logs",
            attributes={
                "http.request.body.bytes": {
                    "bytesValue": _b64(json.dumps({"Authorization": DECOY_A, "email": PII_EMAIL}))
                }
            },
            body="bytesValue JSON payload",
        ),
        _record(
            "log-condition-span-context-error",
            "logs",
            attributes={"authorization": DECOY_A, "service.version": "2.14.0"},
            body="cross-context condition probe",
        ),
        _record(
            "log-deep-nested-payload",
            "logs",
            attributes={
                "request": {
                    "layers": {
                        "transport": {"headers": {"X-Auth-Token": DECOY_B, "Cookie": DECOY_D}}
                    }
                }
            },
            body="deeply nested secret probe",
        ),
    ]
    return tuple(records)
