from __future__ import annotations

import json
from typing import Any

import requests

from .base import DNSProvider, DnsRecordHandle


class CloudflareDNSProvider(DNSProvider):
    API_BASE = "https://api.cloudflare.com/client/v4"

    def __init__(self, api_token: str | None, zone_id: str | None = None) -> None:
        if not api_token:
            raise ValueError("CF_API_TOKEN is required for the Cloudflare DNS provider")
        self.api_token = api_token
        self.fixed_zone_id = zone_id
        self.zone_cache: dict[str, str] = {}
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self.api_token}",
                "Content-Type": "application/json",
            }
        )

    def create_txt_record(
        self,
        fqdn: str,
        value: str,
        ttl: int = 120,
    ) -> DnsRecordHandle:
        zone_id = self._resolve_zone_id(fqdn)
        payload = self._request(
            "POST",
            f"/zones/{zone_id}/dns_records",
            json={
                "type": "TXT",
                "name": fqdn.rstrip("."),
                "content": value,
                "ttl": ttl,
            },
        )
        record_id = payload["result"]["id"]
        return DnsRecordHandle(id=record_id, name=fqdn.rstrip("."), value=value)

    def delete_txt_record(self, record: DnsRecordHandle) -> None:
        zone_id = self._resolve_zone_id(record.name)
        self._request("DELETE", f"/zones/{zone_id}/dns_records/{record.id}")

    def _resolve_zone_id(self, fqdn: str) -> str:
        if self.fixed_zone_id:
            return self.fixed_zone_id

        labels = fqdn.rstrip(".").split(".")
        for index in range(len(labels) - 1):
            candidate = ".".join(labels[index:])
            if candidate in self.zone_cache:
                return self.zone_cache[candidate]
            payload = self._request(
                "GET",
                "/zones",
                params={
                    "name": candidate,
                    "status": "active",
                    "page": 1,
                    "per_page": 1,
                },
            )
            result = payload.get("result", [])
            if result:
                zone_id = result[0]["id"]
                self.zone_cache[candidate] = zone_id
                return zone_id

        raise RuntimeError(f"Could not auto-discover Cloudflare zone for {fqdn}")

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        response = self.session.request(
            method=method,
            url=f"{self.API_BASE}{path}",
            timeout=30,
            **kwargs,
        )
        try:
            payload = response.json()
        except ValueError:
            response.raise_for_status()
            raise RuntimeError(f"Cloudflare API request failed: {response.text}") from None

        if response.ok and payload.get("success"):
            return payload

        errors = payload.get("errors", [])
        details = "; ".join(self._format_error(item) for item in errors) or response.text
        raise RuntimeError(f"Cloudflare API request failed: {details}")

    @staticmethod
    def _format_error(error: dict[str, Any]) -> str:
        message = error.get("message")
        if message:
            return str(message)
        return json.dumps(error, ensure_ascii=False)
