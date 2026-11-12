from dataclasses import replace

import pytest
from test_cert_modules import FakeEnroller, _context
from test_shell import _shell

from ce2t.application.cert.request import CertRequestService, forwarded_context
from ce2t.application.contract import ModuleResult
from ce2t.exceptions import ConfigurationError
from ce2t.models.certificate import Disposition, EnrollmentOutcome


@pytest.mark.parametrize(
    "name",
    ["cert/request", "cert/retrieve", "exploit/esc4", "exploit/esc5",
     "exploit/esc8", "exploit/esc11"],
)
def test_output_modules_prompt_at_run_only_and_do_not_retain_passwords(tmp_path, monkeypatch, name):
    prompts = []
    received = []

    def read_secret(prompt):
        prompts.append(prompt)
        return f"run-secret-{len(prompts)}"

    def run(context):
        received.append(context.pfx_password)
        if context.pfx_password:
            assert context.pfx_password not in repr(context)
        assert "PFX_PASSWORD" not in context.values
        return ModuleResult(status="ok")

    shell, context, output = _shell(tmp_path, secret_reader=read_secret)
    try:
        module = context.select_module(name)
        options = {option.name: option for option in module.options}
        assert options["ENCRYPT_PFX"].default == "false"
        assert "PFX_PASSWORD" not in options
        # Exercise the real module option table and shell without contacting a server.
        monkeypatch.setattr(module, "requires_session", False)
        monkeypatch.setattr(module, "run", run)
        for option in module.options:
            if option.required:
                context.set_option(option.name, "placeholder")
        context.set_option("OUTPUT", "placeholder.pfx")
        shell.dispatch("run")
        assert received == [""]
        shell.dispatch("set ENCRYPT_PFX true")
        assert prompts == []
        shell.dispatch("run")
        shell.dispatch("run")
        assert received == ["", "run-secret-1", "run-secret-2"]
        shell.dispatch("unset ENCRYPT_PFX")
        shell.dispatch("run")
        shell.dispatch("set ENCRYPT_PFX false")
        shell.dispatch("run")
        assert received[-2:] == ["", ""]
        assert len(prompts) == 2
        shell.dispatch("show options")
        assert "run-secret" not in output.getvalue()
        assert "run-secret" not in repr(context.module_values)
        assert "run-secret" not in str(shell.session.history.get_strings())
    finally:
        context.close()


@pytest.mark.parametrize(("flag", "password", "prompt_count"), [
    ("typo", "secret", 0), ("true", "", 1),
])
def test_bad_encryption_input_stops_before_the_module_runs(
    tmp_path, monkeypatch, flag, password, prompt_count,
):
    prompts = []

    def read_secret(prompt):
        prompts.append(prompt)
        return password

    shell, context, output = _shell(tmp_path, secret_reader=read_secret)
    try:
        module = context.select_module("cert/request")
        monkeypatch.setattr(module, "requires_session", False)
        monkeypatch.setattr(module, "run", lambda _: pytest.fail("module must not run"))
        context.module_values.update(
            CA="test", TEMPLATE="test", OUTPUT="test.pfx", ENCRYPT_PFX=flag,
        )
        assert shell.dispatch("run")
        assert len(prompts) == prompt_count
        assert "Error:" in output.getvalue()
        assert "PFX_PASSWORD" not in context.module_values
    finally:
        context.close()


def test_cancelled_prompt_does_not_run_the_module_or_retain_a_password(tmp_path, monkeypatch):
    def cancel(_):
        raise KeyboardInterrupt

    shell, context, _ = _shell(tmp_path, secret_reader=cancel)
    try:
        module = context.select_module("cert/request")
        monkeypatch.setattr(module, "requires_session", False)
        monkeypatch.setattr(module, "run", lambda _: pytest.fail("module must not run"))
        context.module_values.update(
            CA="test", TEMPLATE="test", OUTPUT="test.pfx", ENCRYPT_PFX="true",
        )
        with pytest.raises(KeyboardInterrupt):
            shell.dispatch("run")
        assert "PFX_PASSWORD" not in context.module_values
    finally:
        context.close()


def test_request_requires_the_password_before_creating_files_or_contacting_ca(tmp_path):
    output = tmp_path / "out.pfx"
    context = _context(tmp_path, {
        "CA": "TEST-CA", "TEMPLATE": "ESC1", "OUTPUT": str(output), "ENCRYPT_PFX": "true",
    })
    enroller = FakeEnroller(EnrollmentOutcome(disposition=Disposition.ISSUED))
    try:
        with pytest.raises(ConfigurationError, match="non-empty password"):
            CertRequestService(enroller).run(context)
        assert not output.exists()
        assert not enroller.calls
        forwarded = forwarded_context(replace(context, pfx_password="run-secret"))
        assert forwarded.values["ENCRYPT_PFX"] == "true"
        assert forwarded.pfx_password == "run-secret"
        assert "run-secret" not in repr(forwarded)
    finally:
        context.workspace.close()
