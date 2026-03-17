from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from pathlib import Path

LETSENCRYPT_PRODUCTION = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"


def load_dotenv(path: Path) -> None:
    if not path.exists():
        return

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return int(value)


def env_csv(name: str) -> list[str]:
    value = os.getenv(name, "")
    return [item.strip() for item in value.split(",") if item.strip()]


def normalize_base_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]
    if "." not in domain:
        raise ValueError("DOMAIN must be a fully qualified domain, for example example.com")
    return domain


def normalize_dns_name(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if domain.startswith("*."):
        base = domain[2:]
        if "." not in base:
            raise ValueError(f"Invalid wildcard DNS name: {value}")
        return f"*.{base}"
    if "." not in domain:
        raise ValueError(f"Invalid DNS name: {value}")
    return domain


def unique_preserving_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        output.append(item)
    return output


@dataclass(slots=True)
class Settings:
    domain: str
    email: str
    dns_provider: str
    include_apex: bool
    additional_domains: list[str]
    staging: bool
    propagation_timeout: int
    propagation_interval: int
    dns_resolvers: list[str]
    cleanup_dns_records: bool
    out_dir: Path
    account_key_path: Path
    account_meta_path: Path
    cert_key_path: Path
    cloudflare_api_token: str | None
    cloudflare_zone_id: str | None

    @property
    def acme_directory_url(self) -> str:
        return LETSENCRYPT_STAGING if self.staging else LETSENCRYPT_PRODUCTION

    @property
    def certificate_domains(self) -> list[str]:
        domains = [f"*.{self.domain}"]
        if self.include_apex:
            domains.insert(0, self.domain)
        domains.extend(self.additional_domains)
        return unique_preserving_order(domains)

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "Settings":
        raw_domain = args.domain or os.getenv("DOMAIN")
        if not raw_domain:
            raise ValueError("Missing domain. Pass --domain or set DOMAIN in .env")

        raw_email = args.email or os.getenv("EMAIL")
        if not raw_email:
            raise ValueError("Missing email. Pass --email or set EMAIL in .env")

        domain = normalize_base_domain(raw_domain)
        additional_domains = args.additional_domain or env_csv("ADDITIONAL_DOMAINS")
        sanitized_additional_domains = [
            normalize_dns_name(item) for item in additional_domains
        ]

        out_dir_value = args.out_dir or os.getenv("OUTPUT_DIR")
        out_dir = Path(out_dir_value) if out_dir_value else Path("output") / domain
        out_dir = out_dir.resolve()

        dns_provider = args.dns_provider or os.getenv("DNS_PROVIDER", "cloudflare")

        return cls(
            domain=domain,
            email=raw_email.strip(),
            dns_provider=dns_provider.strip().lower(),
            include_apex=bool(args.include_apex),
            additional_domains=sanitized_additional_domains,
            staging=bool(args.staging),
            propagation_timeout=args.propagation_timeout
            if args.propagation_timeout is not None
            else env_int("PROPAGATION_TIMEOUT", 600),
            propagation_interval=args.propagation_interval
            if args.propagation_interval is not None
            else env_int("PROPAGATION_INTERVAL", 15),
            dns_resolvers=env_csv("DNS_RESOLVERS") or ["1.1.1.1", "8.8.8.8"],
            cleanup_dns_records=bool(args.cleanup_dns),
            out_dir=out_dir,
            account_key_path=out_dir / "account.key.pem",
            account_meta_path=out_dir / "account.json",
            cert_key_path=out_dir / "privkey.pem",
            cloudflare_api_token=os.getenv("CF_API_TOKEN"),
            cloudflare_zone_id=os.getenv("CF_ZONE_ID"),
        )
