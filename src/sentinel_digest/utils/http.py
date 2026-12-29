"""Shared HTTP client helpers with retry + backoff."""

from __future__ import annotations

import logging
from typing import Any, Optional

import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
DEFAULT_HEADERS = {
    "User-Agent": "sentinel-digest/0.1.0 (+https://github.com/abrahamdaud/sentinel-digest)",
    "Accept": "application/json",
}


@retry(
    retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
    stop=stop_after_attempt(4),
    wait=wait_exponential(multiplier=1, min=1, max=30),
    reraise=True,
)
def get_json(
    url: str,
    *,
    params: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    etag: Optional[str] = None,
    timeout: Optional[httpx.Timeout] = None,
) -> tuple[Any, Optional[str], int]:
    """GET JSON with retry. Returns (body, new_etag, status_code). On 304, body is None."""
    hdrs = {**DEFAULT_HEADERS, **(headers or {})}
    if etag:
        hdrs["If-None-Match"] = etag

    with httpx.Client(timeout=timeout or DEFAULT_TIMEOUT, follow_redirects=True) as client:
        resp = client.get(url, params=params, headers=hdrs)
        new_etag = resp.headers.get("ETag")
        if resp.status_code == 304:
            return None, new_etag or etag, 304
        resp.raise_for_status()
        return resp.json(), new_etag, resp.status_code


@retry(
    retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
    stop=stop_after_attempt(4),
    wait=wait_exponential(multiplier=1, min=1, max=30),
    reraise=True,
)
def get_text(
    url: str,
    *,
    headers: Optional[dict[str, str]] = None,
    timeout: Optional[httpx.Timeout] = None,
) -> str:
    hdrs = {**DEFAULT_HEADERS, **(headers or {})}
    with httpx.Client(timeout=timeout or DEFAULT_TIMEOUT, follow_redirects=True) as client:
        resp = client.get(url, headers=hdrs)
        resp.raise_for_status()
        return resp.text
