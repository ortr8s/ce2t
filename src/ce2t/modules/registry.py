from __future__ import annotations

from collections.abc import Iterable

from ce2t.modules.base import BaseModule
from ce2t.modules.cert_auth import CertAuthModule
from ce2t.modules.cert_request import CertRequestModule
from ce2t.modules.cert_resubmit import CertResubmitModule
from ce2t.modules.cert_retrieve import CertRetrieveModule
from ce2t.modules.exploit_esc4 import ExploitEsc4Module
from ce2t.modules.exploit_esc5 import ExploitEsc5Module
from ce2t.modules.exploit_esc7 import ExploitEsc7Module
from ce2t.modules.exploit_esc8 import ExploitEsc8Module
from ce2t.modules.rollback import RollbackModule
from ce2t.modules.scan_all import ScanAllModule


class ModuleRegistry:
    def __init__(self, modules: Iterable[BaseModule] | None = None) -> None:
        selected = (
            tuple(modules)
            if modules is not None
            else (
                ScanAllModule(),
                CertRequestModule(),
                CertResubmitModule(),
                CertRetrieveModule(),
                CertAuthModule(),
                ExploitEsc4Module(),
                ExploitEsc5Module(),
                ExploitEsc7Module(),
                ExploitEsc8Module(),
                RollbackModule(),
            )
        )
        self._modules = {module.name: module for module in selected}

    def get(self, name: str) -> BaseModule | None:
        return self._modules.get(name.casefold())

    def all(self) -> tuple[BaseModule, ...]:
        return tuple(self._modules[name] for name in sorted(self._modules))
