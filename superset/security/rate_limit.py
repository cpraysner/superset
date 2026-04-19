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
"""Lightweight per-key sliding-window rate limiter.

Used by sensitive security endpoints (e.g. password reset) where a simple,
process-local limit is sufficient to defeat casual brute-force and
user-enumeration attempts. For multi-process deployments an external,
shared-state limiter (e.g. Flask-Limiter backed by Redis) should be
configured at the application level.
"""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from time import monotonic


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter.

    Counts requests per key within a rolling time window. The limiter
    records a hit only when the request is permitted, so rejected requests
    do not extend the window.
    """

    def __init__(self, max_requests: int, window_seconds: float) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._max_requests = max_requests
        self._window_seconds = float(window_seconds)
        self._history: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def window_seconds(self) -> float:
        return self._window_seconds

    def is_allowed(self, key: str) -> bool:
        """Return True and record a hit, or False if the key is over limit."""
        cutoff = monotonic() - self._window_seconds
        with self._lock:
            history = self._history[key]
            while history and history[0] < cutoff:
                history.popleft()
            if len(history) >= self._max_requests:
                return False
            history.append(monotonic())
            return True

    def reset(self, key: str | None = None) -> None:
        """Clear history for a single key or all keys."""
        with self._lock:
            if key is None:
                self._history.clear()
            else:
                self._history.pop(key, None)
