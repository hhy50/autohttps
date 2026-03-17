from .base import DNSProvider, DnsRecordHandle
from .cloudflare import CloudflareDNSProvider


def build_dns_provider(settings) -> DNSProvider:
    if settings.dns_provider == "cloudflare":
        return CloudflareDNSProvider(
            api_token=settings.cloudflare_api_token,
            zone_id=settings.cloudflare_zone_id,
        )
    raise ValueError(f"Unsupported DNS provider: {settings.dns_provider}")
