# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.
import logging
from typing import Any

import pytest

from superset.app import SupersetApp
from superset.extensions import csrf, limiter


@pytest.mark.parametrize(
    "app",
    [{"WTF_CSRF_ENABLED": True}],
    indirect=True,
)
def test_csrf_exempt_blueprints(app_context: None) -> None:
    """
    Test that only FAB security API blueprints (which use token-based auth)
    are exempt from CSRF protection.
    """
    assert {blueprint.name for blueprint in csrf._exempt_blueprints} == {
        "SupersetGroupApi",
        "MenuApi",
        "SecurityApi",
        "OpenApi",
        "PermissionViewMenuApi",
        "SupersetRoleApi",
        "SupersetUserApi",
        "PermissionApi",
        "ViewMenuApi",
    }


@pytest.mark.parametrize(
    "app",
    [
        {
            "WTF_CSRF_ENABLED": True,
            "FAB_API_KEY_ENABLED": True,
        }
    ],
    indirect=True,
)
def test_csrf_exempt_blueprints_with_api_key(app: Any, app_context: None) -> None:
    """
    Test that ApiKeyApi blueprint is CSRF-exempt when FAB_API_KEY_ENABLED
    config is enabled.
    """
    assert "ApiKeyApi" in {blueprint.name for blueprint in csrf._exempt_blueprints}


def _post_password_reset(client: Any) -> Any:
    return client.post(
        "/api/v1/security/password-reset",
        json={"email": "user@example.com"},
    )


@pytest.mark.parametrize(
    "app",
    [{"RATELIMIT_STORAGE_URI": "memory://"}],
    indirect=True,
)
def test_password_reset_generic_response(
    app: SupersetApp, app_context: None, client: Any
) -> None:
    """
    The password-reset endpoint always responds with a generic success payload
    to avoid leaking whether a given email corresponds to an existing account.
    """
    limiter.reset()
    response = _post_password_reset(client)
    assert response.status_code == 200
    payload = response.get_json()
    assert "password reset link" in payload["message"].lower()


@pytest.mark.parametrize(
    "app",
    [{"RATELIMIT_STORAGE_URI": "memory://"}],
    indirect=True,
)
def test_password_reset_requires_email(
    app: SupersetApp, app_context: None, client: Any
) -> None:
    limiter.reset()
    response = client.post("/api/v1/security/password-reset", json={})
    assert response.status_code == 400


@pytest.mark.parametrize(
    "app",
    [{"RATELIMIT_STORAGE_URI": "memory://"}],
    indirect=True,
)
def test_password_reset_rate_limit(
    app: SupersetApp,
    app_context: None,
    client: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Regression test for the missing rate limit on /api/v1/security/password-reset.

    The endpoint must allow at most 5 requests per minute per IP and emit a
    warning log when the limit is breached.
    """
    limiter.reset()
    assert limiter.enabled is True

    for _ in range(5):
        response = _post_password_reset(client)
        assert response.status_code == 200

    with caplog.at_level(logging.WARNING, logger="superset.security.api"):
        throttled = _post_password_reset(client)

    assert throttled.status_code == 429
    assert any(
        "Rate limit exceeded on password-reset endpoint" in record.message
        for record in caplog.records
    )
