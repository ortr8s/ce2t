from __future__ import annotations

from collections.abc import Iterable

from ce2t.modules.base import BaseModule
from ce2t.modules.cert.auth import CertAuthModule
from ce2t.modules.cert.request import CertRequestModule
from ce2t.modules.cert.resubmit import CertResubmitModule
from ce2t.modules.cert.retrieve import CertRetrieveModule
from ce2t.modules.exploit.esc4 import ExploitEsc4Module
from ce2t.modules.exploit.esc5 import ExploitEsc5Module
from ce2t.modules.exploit.esc7 import ExploitEsc7Module
from ce2t.modules.exploit.esc8 import ExploitEsc8Module
from ce2t.modules.exploit.esc11 import ExploitEsc11Module
from ce2t.modules.exploit.rollback import RollbackModule
from ce2t.modules.scan.all import ScanAllModule
from ce2t.modules.user.modify import UserModifyModule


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
                UserModifyModule(),
                ExploitEsc4Module(),
                ExploitEsc5Module(),
                ExploitEsc7Module(),
                ExploitEsc8Module(),
                ExploitEsc11Module(),
                RollbackModule(),
            )
        )
        self._modules = {module.name: module for module in selected}

    def get(self, name: str) -> BaseModule | None:
        return self._modules.get(name.casefold())

    def all(self) -> tuple[BaseModule, ...]:
        return tuple(self._modules[name] for name in sorted(self._modules))
