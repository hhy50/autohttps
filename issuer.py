from __future__ import annotations

import datetime as dt
import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import dns.exception
import dns.resolver
import josepy as jose
from acme import challenges, client as acme_client, messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .config import Settings
from .dns import DNSProvider, DnsRecordHandle, build_dns_provider

LOGGER = logging.getLogger(__name__)
USER_AGENT = "autohttps-wildcard/0.1.0"
CERTIFICATE_PATTERN = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


@dataclass(slots=True)
class PendingDnsChallenge:
    display_domain: str
    record_name: str
    record_value: str
    challenge_body: messages.ChallengeBody


def obtain_wildcard_certificate(settings: Settings) -> Path:
    settings.out_dir.mkdir(parents=True, exist_ok=True)

    account_key, account_key_created = load_or_create_rsa_key(
        settings.account_key_path,
        key_size=4096,
    )
    cert_key, _ = load_or_create_rsa_key(
        settings.cert_key_path,
        key_size=2048,
    )

    account_jwk = jose.JWKRSA(key=account_key)
    client = create_acme_client(account_jwk, settings)
    account = ensure_acme_account(
        client=client,
        email=settings.email,
        create_new_account=account_key_created,
    )
    write_account_metadata(settings, account)

    csr_pem = build_csr(cert_key, settings.certificate_domains)
    LOGGER.info("Requesting order for domains: %s", ", ".join(settings.certificate_domains))
    order = client.new_order(csr_pem)
    pending_challenges = collect_dns_challenges(order.authorizations, account_jwk)
    dns_provider = build_dns_provider(settings)
    created_records: list[DnsRecordHandle] = []

    try:
        for challenge_request in pending_challenges:
            LOGGER.info(
                "Creating TXT record %s for %s",
                challenge_request.record_name,
                challenge_request.display_domain,
            )
            handle = dns_provider.create_txt_record(
                fqdn=challenge_request.record_name,
                value=challenge_request.record_value,
            )
            created_records.append(handle)

        wait_for_dns_propagation(
            challenges_to_check=pending_challenges,
            resolvers=settings.dns_resolvers,
            timeout_seconds=settings.propagation_timeout,
            interval_seconds=settings.propagation_interval,
        )

        for challenge_request in pending_challenges:
            LOGGER.info("Submitting ACME challenge for %s", challenge_request.display_domain)
            response = challenge_request.challenge_body.response(account_jwk)
            client.answer_challenge(challenge_request.challenge_body, response)

        deadline = dt.datetime.now() + dt.timedelta(seconds=180)
        finalized_order = client.poll_and_finalize(order, deadline=deadline)
        write_certificate_files(
            out_dir=settings.out_dir,
            cert_key=cert_key,
            fullchain_pem=finalized_order.fullchain_pem,
        )
        write_issue_metadata(settings, finalized_order)
        return settings.out_dir / "fullchain.pem"
    finally:
        if settings.cleanup_dns_records:
            cleanup_dns_records(dns_provider, created_records)


def create_acme_client(
    account_jwk: jose.JWKRSA,
    settings: Settings,
) -> acme_client.ClientV2:
    network = acme_client.ClientNetwork(
        key=account_jwk,
        user_agent=USER_AGENT,
    )
    directory = acme_client.ClientV2.get_directory(
        settings.acme_directory_url,
        network,
    )
    return acme_client.ClientV2(directory, network)


def ensure_acme_account(
    client: acme_client.ClientV2,
    email: str,
    create_new_account: bool,
) -> messages.RegistrationResource:
    if not create_new_account:
        placeholder = messages.RegistrationResource(
            body=messages.Registration(),
            uri="https://example.invalid/acme-account",
        )
        try:
            LOGGER.info("Loading existing ACME account")
            return client.query_registration(placeholder)
        except messages.Error as exc:
            if exc.code != "accountDoesNotExist":
                raise
            LOGGER.info("No ACME account found for the existing account key, creating one")

    LOGGER.info("Creating ACME account")
    return client.new_account(
        messages.NewRegistration.from_data(
            email=email,
            terms_of_service_agreed=True,
        )
    )


def load_or_create_rsa_key(
    path: Path,
    key_size: int,
) -> tuple[rsa.RSAPrivateKey, bool]:
    if path.exists():
        key = serialization.load_pem_private_key(
            path.read_bytes(),
            password=None,
        )
        if not isinstance(key, rsa.RSAPrivateKey):
            raise TypeError(f"Expected an RSA private key in {path}")
        return key, False

    path.parent.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key, True


def build_csr(
    private_key: rsa.RSAPrivateKey,
    domains: list[str],
) -> bytes:
    if not domains:
        raise ValueError("At least one domain is required to build a CSR")

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, domains[0]),
        ]
    )
    san_entries = [x509.DNSName(domain) for domain in domains]
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


def collect_dns_challenges(
    authorizations: Iterable[messages.AuthorizationResource],
    account_jwk: jose.JWKRSA,
) -> list[PendingDnsChallenge]:
    pending: list[PendingDnsChallenge] = []

    for authorization in authorizations:
        identifier = authorization.body.identifier.value
        display_domain = (
            f"*.{identifier}" if getattr(authorization.body, "wildcard", False) else identifier
        )

        dns_challenge = next(
            (
                challenge_body
                for challenge_body in authorization.body.challenges
                if isinstance(challenge_body.chall, challenges.DNS01)
            ),
            None,
        )
        if dns_challenge is None:
            raise RuntimeError(f"No dns-01 challenge available for {display_domain}")

        pending.append(
            PendingDnsChallenge(
                display_domain=display_domain,
                record_name=dns_challenge.validation_domain_name(identifier).rstrip("."),
                record_value=dns_challenge.validation(account_jwk),
                challenge_body=dns_challenge,
            )
        )

    return pending


def wait_for_dns_propagation(
    challenges_to_check: list[PendingDnsChallenge],
    resolvers: list[str],
    timeout_seconds: int,
    interval_seconds: int,
) -> None:
    expected_records = {
        (challenge.record_name, challenge.record_value): challenge.display_domain
        for challenge in challenges_to_check
    }
    deadline = time.monotonic() + timeout_seconds

    while time.monotonic() < deadline:
        unresolved: list[str] = []

        for (record_name, record_value), display_domain in expected_records.items():
            visible_everywhere = True

            for resolver_ip in resolvers:
                visible_values = lookup_txt_records(record_name, resolver_ip)
                if record_value not in visible_values:
                    visible_everywhere = False
                    unresolved.append(f"{display_domain} via {resolver_ip}")
                    break

            if visible_everywhere:
                LOGGER.info("TXT propagated for %s", display_domain)

        if not unresolved:
            return

        LOGGER.info(
            "Waiting for DNS propagation: %s",
            ", ".join(unresolved),
        )
        time.sleep(interval_seconds)

    raise TimeoutError(
        "Timed out while waiting for DNS TXT propagation. "
        "Increase PROPAGATION_TIMEOUT and try again."
    )


def lookup_txt_records(record_name: str, resolver_ip: str) -> set[str]:
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = [resolver_ip]
    resolver.timeout = 5
    resolver.lifetime = 5

    try:
        answer = resolver.resolve(record_name, "TXT")
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
    ):
        return set()

    values: set[str] = set()
    for rdata in answer:
        raw_strings = getattr(rdata, "strings", None)
        if raw_strings:
            values.add(b"".join(raw_strings).decode("utf-8"))
            continue
        values.add(rdata.to_text().strip('"'))
    return values


def write_certificate_files(
    out_dir: Path,
    cert_key: rsa.RSAPrivateKey,
    fullchain_pem: str,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)

    fullchain_text = fullchain_pem.strip() + "\n"
    matches = CERTIFICATE_PATTERN.findall(fullchain_text)
    if not matches:
        raise RuntimeError("ACME server returned an empty certificate chain")

    cert_pem = matches[0].strip() + "\n"
    chain_pem = ""
    if len(matches) > 1:
        chain_pem = "\n".join(item.strip() for item in matches[1:]).strip() + "\n"

    (out_dir / "fullchain.pem").write_text(fullchain_text, encoding="utf-8")
    (out_dir / "cert.pem").write_text(cert_pem, encoding="utf-8")
    if chain_pem:
        (out_dir / "chain.pem").write_text(chain_pem, encoding="utf-8")
    (out_dir / "privkey.pem").write_bytes(
        cert_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def write_account_metadata(
    settings: Settings,
    account: messages.RegistrationResource,
) -> None:
    payload = {
        "email": settings.email,
        "directory": settings.acme_directory_url,
        "account_uri": account.uri,
        "updated_at": dt.datetime.utcnow().isoformat() + "Z",
    }
    settings.account_meta_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def write_issue_metadata(
    settings: Settings,
    order: messages.OrderResource,
) -> None:
    payload = {
        "domain": settings.domain,
        "certificate_domains": settings.certificate_domains,
        "directory": settings.acme_directory_url,
        "order_uri": order.uri,
        "issued_at": dt.datetime.utcnow().isoformat() + "Z",
        "output_dir": str(settings.out_dir),
    }
    (settings.out_dir / "issue.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def cleanup_dns_records(
    provider: DNSProvider,
    created_records: list[DnsRecordHandle],
) -> None:
    for record in reversed(created_records):
        try:
            LOGGER.info("Deleting TXT record %s", record.name)
            provider.delete_txt_record(record)
        except Exception as exc:  # pragma: no cover
            LOGGER.warning("Failed to delete %s: %s", record.name, exc)
