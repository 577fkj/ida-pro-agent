from __future__ import annotations

import secrets

from mcp.server.auth.provider import AccessToken


class BearerTokenVerifier:
    def __init__(self, token: str) -> None:
        self._token = token.encode("utf-8")

    async def verify_token(self, token: str) -> AccessToken | None:
        if not secrets.compare_digest(token.encode("utf-8"), self._token):
            return None
        return AccessToken(token=token, client_id="ida-pro-agent", scopes=[])
