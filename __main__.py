from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .config import Settings, env_bool, load_dotenv
from .issuer import obtain_wildcard_certificate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Use Let's Encrypt + DNS-01 to issue a wildcard certificate.",
    )
    parser.add_argument("--domain", help="Base domain, for example: example.com")
    parser.add_argument("--email", help="Let's Encrypt account email")
    parser.add_argument(
        "--dns-provider",
        default=None,
        choices=["cloudflare"],
        help="DNS provider used to create TXT challenge records",
    )
    parser.add_argument(
        "--additional-domain",
        action="append",
        default=None,
        help="Extra SAN entry, can be passed multiple times",
    )
    parser.add_argument("--out-dir", default=None, help="Certificate output directory")
    parser.add_argument(
        "--propagation-timeout",
        type=int,
        default=None,
        help="Seconds to wait for TXT record propagation",
    )
    parser.add_argument(
        "--propagation-interval",
        type=int,
        default=None,
        help="Polling interval while checking TXT propagation",
    )
    parser.add_argument(
        "--staging",
        dest="staging",
        action="store_true",
        help="Use Let's Encrypt staging environment",
    )
    parser.add_argument(
        "--production",
        dest="staging",
        action="store_false",
        help="Use Let's Encrypt production environment",
    )
    parser.set_defaults(staging=env_bool("STAGING", False))
    parser.add_argument(
        "--include-apex",
        dest="include_apex",
        action="store_true",
        help="Include example.com in the certificate",
    )
    parser.add_argument(
        "--skip-apex",
        dest="include_apex",
        action="store_false",
        help="Do not include the apex domain, only the wildcard name",
    )
    parser.set_defaults(include_apex=env_bool("INCLUDE_APEX", True))
    parser.add_argument(
        "--cleanup-dns",
        dest="cleanup_dns",
        action="store_true",
        help="Delete TXT challenge records after issuance",
    )
    parser.add_argument(
        "--keep-dns",
        dest="cleanup_dns",
        action="store_false",
        help="Keep TXT challenge records after issuance",
    )
    parser.set_defaults(cleanup_dns=env_bool("CLEANUP_DNS", True))
    parser.add_argument("--verbose", action="store_true", help="Show debug logs")
    return parser


def main() -> int:
    load_dotenv(Path(".env"))
    parser = build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s",
    )

    try:
        settings = Settings.from_args(args)
        fullchain_path = obtain_wildcard_certificate(settings)
    except Exception as exc:  # pragma: no cover
        if args.verbose:
            logging.exception("Certificate issuance failed")
        else:
            logging.error("Certificate issuance failed: %s", exc)
        return 1

    logging.info("Certificate issuance completed successfully.")
    logging.info("fullchain.pem: %s", fullchain_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
