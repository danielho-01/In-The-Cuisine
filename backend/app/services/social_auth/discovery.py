# backend/app/services/social_auth/discovery.py
import httpx
from typing import Any

class OIDCDiscoveryClient:
    """Fetches and caches OIDC provider metadata from the standard well-known endpoint."""

    def __init__(self, discovery_url: str):
        self.discovery_url = discovery_url
        self._metadata: dict[str, Any] | None = None

    async def get_metadata(self) -> dict[str, Any]:
        """Fetch OIDC metadata or return cached values."""
        if self._metadata is not None:
            return self._metadata

        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(self.discovery_url)
            response.raise_for_status()
            self._metadata = response.json()
            return self._metadata