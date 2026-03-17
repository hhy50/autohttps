from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(slots=True)
class DnsRecordHandle:
    id: str
    name: str
    value: str


class DNSProvider(ABC):
    @abstractmethod
    def create_txt_record(
        self,
        fqdn: str,
        value: str,
        ttl: int = 120,
    ) -> DnsRecordHandle:
        raise NotImplementedError

    @abstractmethod
    def delete_txt_record(self, record: DnsRecordHandle) -> None:
        raise NotImplementedError
