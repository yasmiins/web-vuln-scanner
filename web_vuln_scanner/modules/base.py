from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, ClassVar

from ..findings import Finding

if TYPE_CHECKING:
    from ..scanner import ScanContext


class Module(ABC):
    name: ClassVar[str]
    description: ClassVar[str]

    @abstractmethod
    def run(self, ctx: "ScanContext") -> list[Finding]: ...
