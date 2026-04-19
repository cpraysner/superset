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
from collections.abc import Iterator
from typing import Any

import pytest

from superset.security.api import (
    _reset_password_reset_rate_limiter,
    PASSWORD_RESET_RATE_LIMIT_DEFAULT_MAX_REQUESTS,
)
from superset.security.rate_limit import SlidingWindowRateLimiter

PASSWORD_RESET_URL = "/api/v1/security/password-reset/"  # noqa: S105


@pytest.fixture(autouse=True)
def _reset_limiter() -> Iterator[None]:
    _reset_password_reset_rate_limiter()
    yield
    _reset_password_reset_rate_limiter()


def test_password_reset_returns_uniform_response(client: Any) -> None:
    """Unknown accounts must not be distinguishable from known ones."""
    response = client.post(PASSWORD_RESET_URL, json={"email": "nobody@example.com"})
    assert response.status_code == 200
    assert "password reset link" in response.json["message"].lower()


def test_password_reset_rejects_invalid_email(client: Any) -> None:
    response = client.post(PASSWORD_RESET_URL, json={"email": "not-an-email"})
    assert response.status_code == 400


def test_password_reset_rate_limited_per_ip(
    client: Any,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """After 5 requests/min/IP the endpoint returns 429 and logs a warning."""
    caplog.set_level(logging.WARNING, logger="superset.security.api")
    payload = {"email": "user@example.com"}
    headers = {"X-Forwarded-For": "10.0.0.42"}

    for _ in range(PASSWORD_RESET_RATE_LIMIT_DEFAULT_MAX_REQUESTS):
        ok = client.post(PASSWORD_RESET_URL, json=payload, headers=headers)
        assert ok.status_code == 200

    throttled = client.post(PASSWORD_RESET_URL, json=payload, headers=headers)
    assert throttled.status_code == 429
    assert throttled.headers.get("Retry-After") == "60"
    assert any(
        "Password reset request throttled" in rec.message and "10.0.0.42" in rec.message
        for rec in caplog.records
    )


def test_password_reset_rate_limit_is_per_ip(client: Any) -> None:
    """Limiting one IP must not penalize another."""
    payload = {"email": "user@example.com"}
    first_ip = {"X-Forwarded-For": "10.0.0.1"}
    second_ip = {"X-Forwarded-For": "10.0.0.2"}

    for _ in range(PASSWORD_RESET_RATE_LIMIT_DEFAULT_MAX_REQUESTS):
        assert (
            client.post(PASSWORD_RESET_URL, json=payload, headers=first_ip).status_code
            == 200
        )

    throttled = client.post(PASSWORD_RESET_URL, json=payload, headers=first_ip)
    assert throttled.status_code == 429

    # A different IP is unaffected.
    ok = client.post(PASSWORD_RESET_URL, json=payload, headers=second_ip)
    assert ok.status_code == 200


def test_sliding_window_rate_limiter_unit() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
    key = "1.2.3.4"
    assert limiter.is_allowed(key) is True
    assert limiter.is_allowed(key) is True
    assert limiter.is_allowed(key) is True
    assert limiter.is_allowed(key) is False
    # Other keys are independent
    assert limiter.is_allowed("5.6.7.8") is True
    # reset() clears history
    limiter.reset(key)
    assert limiter.is_allowed(key) is True
