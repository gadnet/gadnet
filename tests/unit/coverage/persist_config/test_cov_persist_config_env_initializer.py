from __future__ import annotations

import os
import pathlib
import secrets
import subprocess
import sys
import types

import pytest

from api.infrastructure.configuration import env_initializer as ei

EI = ei.EnvironmentInitializer
CRIT = list(EI.CRITICAL_SECRETS)


@pytest.fixture
def clean_env(monkeypatch):
    for name in CRIT + ["COVPC_PLAIN", "COVPC_QUOTED", "COVPC_TAB", "COVPC_KEEP"]:
        monkeypatch.setenv(name, "x")
        monkeypatch.delenv(name)
    return monkeypatch


def make_init(tmp_path, env_text: str | None = None):
    inst = object.__new__(EI)
    inst.project_root = tmp_path
    inst.env_path = tmp_path / ".env"
    if env_text is not None:
        inst.env_path.write_text(env_text)
    inst.generator_script = tmp_path / "gen.py"
    inst.validation_results = {}
    return inst


def strong_env() -> dict[str, str]:
    return {name: secrets.token_urlsafe(64) for name in CRIT}


def test_set_env_secret(clean_env):
    with pytest.raises(ValueError):
        ei._set_env_secret("COVPC_PLAIN", "")
    ei._set_env_secret("COVPC_PLAIN", "v")
    assert os.environ["COVPC_PLAIN"] == "v"


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("JWT_SECRET_KEY", "jwt"),
        ("ZT_FILE_ENCRYPTION_KEY", "encryption"),
        ("API_SECRET_KEY", "api_key"),
        ("REDIS_PASSWORD", "password"),
        ("ZT_PIN_PEPPER", "general"),
    ],
)
def test_get_key_type(tmp_path, name, kind):
    assert make_init(tmp_path)._get_key_type(name) == kind


def test_init_resolves_relative_env_and_loads(tmp_path, clean_env, monkeypatch):
    monkeypatch.setattr(ei, "_resolve_env_file", lambda: ".env")
    calls = []
    monkeypatch.setattr(EI, "_load_env_file", lambda self: calls.append(self))
    inst = EI()
    assert inst.env_path == inst.project_root / ".env"
    assert inst.generator_script.name == "generate-secure-env.py"
    assert calls == [inst]


def test_init_absolute_env_path(tmp_path, monkeypatch):
    target = tmp_path / "abs.env"
    monkeypatch.setattr(ei, "_resolve_env_file", lambda: str(target))
    monkeypatch.setattr(EI, "_load_env_file", lambda self: None)
    assert EI().env_path == target


def test_initialize_secure_environment_delegates(monkeypatch):
    seen = []

    class Fake:
        def ensure_secure_environment(self, auto_generate):
            seen.append(auto_generate)
            return True

    monkeypatch.setattr(ei, "env_initializer", Fake())
    assert ei.initialize_secure_environment() is True
    assert seen == [True]


def test_readiness_nothing_loaded(tmp_path, clean_env):
    ready, res = make_init(tmp_path).check_environment_readiness()
    assert ready is False
    assert res["environment_loaded"] is False
    assert "FATAL" in res["recommendations"][0]


def test_readiness_missing_and_weak(tmp_path, clean_env):
    clean_env.setenv("JWT_SECRET_KEY", secrets.token_urlsafe(64))
    clean_env.setenv("ENCRYPTION_KEY", "weak")
    ready, res = make_init(tmp_path).check_environment_readiness()
    assert ready is False
    assert res["environment_loaded"] is True
    assert "ENCRYPTION_KEY" in res["weak_secrets"]
    assert "REDIS_PASSWORD" in res["missing_secrets"]
    assert res["validation_details"]["REDIS_PASSWORD"]["status"] == "missing"
    assert len(res["recommendations"]) == 2


def test_readiness_all_strong_and_summary(tmp_path, clean_env):
    for k, v in strong_env().items():
        clean_env.setenv(k, v)
    inst = make_init(tmp_path)
    ready, res = inst.check_environment_readiness()
    assert ready is True, res
    summary = inst.get_security_summary()
    assert summary["secure"] is True
    assert summary["total_secrets"] == len(CRIT)
    assert summary["secure_secrets"] == len(CRIT)
    assert summary["missing_secrets"] == 0
    assert summary["average_entropy"] > 0


def test_summary_without_entropy(tmp_path, clean_env):
    summary = make_init(tmp_path).get_security_summary()
    assert summary["average_entropy"] == 0.0
    assert summary["meets_owasp_2024"] is False


def test_load_env_file_parses_values(tmp_path, clean_env):
    clean_env.setenv("JWT_SECRET_KEY", "stale")
    clean_env.setenv("COVPC_KEEP", "system")
    text = (
        "# comment\n\n"
        "JWT_SECRET_KEY=fromfile\n"
        "COVPC_PLAIN=abc  # trailing\n"
        "COVPC_TAB=tabbed\t# c\n"
        'COVPC_QUOTED="has # hash"\n'
        "COVPC_KEEP=file\n"
        "NOEQUALS\n"
    )
    make_init(tmp_path, text)._load_env_file()
    assert os.environ["JWT_SECRET_KEY"] == "fromfile"
    assert os.environ["COVPC_PLAIN"] == "abc"
    assert os.environ["COVPC_TAB"] == "tabbed"
    assert os.environ["COVPC_QUOTED"] == "has # hash"
    assert os.environ["COVPC_KEEP"] == "system"


def test_load_env_file_all_secrets_present(tmp_path, clean_env):
    env = strong_env()
    make_init(
        tmp_path, "".join(f"{k}='{v}'\n" for k, v in env.items())
    )._load_env_file()
    assert all(os.environ[k] == v for k, v in env.items())


def test_load_env_file_missing_non_production(tmp_path, clean_env, monkeypatch):
    monkeypatch.setattr(ei, "IS_PRODUCTION", False)
    make_init(tmp_path)._load_env_file()
    assert "JWT_SECRET_KEY" not in os.environ
    for k, v in strong_env().items():
        clean_env.setenv(k, v)
    make_init(tmp_path)._load_env_file()


def test_load_env_file_missing_production_windows(tmp_path, clean_env, monkeypatch):
    monkeypatch.setattr(ei, "IS_PRODUCTION", True)
    monkeypatch.setattr(ei, "sys", types.SimpleNamespace(platform="win32"))
    with pytest.raises(FileNotFoundError, match=r"cp .env.example"):
        make_init(tmp_path)._load_env_file()


def test_load_env_file_missing_production_linux_fix_fails(
    tmp_path, clean_env, monkeypatch
):
    monkeypatch.setattr(ei, "IS_PRODUCTION", True)
    monkeypatch.setattr(ei, "sys", types.SimpleNamespace(platform="linux"))
    inst = make_init(tmp_path)
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (False, "nope"))
    with pytest.raises(FileNotFoundError, match="Missing secrets"):
        inst._load_env_file()


def test_load_env_file_missing_production_linux_fix_creates(
    tmp_path, clean_env, monkeypatch
):
    monkeypatch.setattr(ei, "IS_PRODUCTION", True)
    monkeypatch.setattr(ei, "sys", types.SimpleNamespace(platform="linux"))
    inst = make_init(tmp_path)

    def fix():
        inst.env_path.write_text("COVPC_PLAIN=created\n")
        return True, "ok"

    monkeypatch.setattr(inst, "fix_env_permissions", fix)
    inst._load_env_file()
    assert os.environ["COVPC_PLAIN"] == "created"


def _deny_first_open(monkeypatch, times=1):
    import builtins

    real_open = builtins.open
    state = {"n": 0}

    def fake_open(file, *a, **k):
        if str(file).endswith(".env") and state["n"] < times:
            state["n"] += 1
            raise PermissionError("denied")
        return real_open(file, *a, **k)

    monkeypatch.setattr(builtins, "open", fake_open)


def test_load_env_permission_error_fix_succeeds(tmp_path, clean_env, monkeypatch):
    inst = make_init(
        tmp_path, 'COVPC_PLAIN="v1"  \nCOVPC_TAB=t\t# x\nCOVPC_KEEP=a #b\n'
    )
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (True, "ok"))
    _deny_first_open(monkeypatch)
    inst._load_env_file()
    assert os.environ["COVPC_PLAIN"] == "v1"
    assert os.environ["COVPC_TAB"] == "t"
    assert os.environ["COVPC_KEEP"] == "a"


def test_load_env_permission_error_fix_then_retry_fails(
    tmp_path, clean_env, monkeypatch
):
    inst = make_init(tmp_path, "COVPC_PLAIN=v\n")
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (True, "ok"))
    _deny_first_open(monkeypatch, times=2)
    with pytest.raises(PermissionError, match="after permission fix"):
        inst._load_env_file()


def test_load_env_permission_error_fix_fails(tmp_path, clean_env, monkeypatch):
    inst = make_init(tmp_path, "COVPC_PLAIN=v\n")
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (False, "manual"))
    _deny_first_open(monkeypatch)
    with pytest.raises(PermissionError, match="Auto-fix failed"):
        inst._load_env_file()


def test_load_env_generic_error_is_logged(tmp_path, clean_env, monkeypatch):
    import builtins

    inst = make_init(tmp_path, "COVPC_PLAIN=v\n")
    real_open = builtins.open

    def fake_open(file, *a, **k):
        if str(file).endswith(".env"):
            raise UnicodeDecodeError("utf-8", b"x", 0, 1, "bad")
        return real_open(file, *a, **k)

    monkeypatch.setattr(builtins, "open", fake_open)
    inst._load_env_file()
    assert "COVPC_PLAIN" not in os.environ


class _SymlinkEnv:

    def __init__(self, target, exists=True):
        self.target = target
        self._exists = exists

    def is_symlink(self):
        return True

    def resolve(self):
        return self.target

    def exists(self):
        return self._exists

    def __fspath__(self):
        return os.fspath(self.target)

    def __str__(self):
        return f"symlink->{self.target}"


def test_load_env_symlink_target_ok(tmp_path, clean_env):
    target = tmp_path / "real.env"
    target.write_text("COVPC_PLAIN=via_link\n")
    inst = make_init(tmp_path)
    inst.env_path = _SymlinkEnv(target)
    inst._load_env_file()
    assert os.environ["COVPC_PLAIN"] == "via_link"


@pytest.mark.parametrize("fix_ok", [True, False])
def test_load_env_symlink_target_missing(tmp_path, clean_env, monkeypatch, fix_ok):
    monkeypatch.setattr(ei, "IS_PRODUCTION", False)
    target = tmp_path / "missing.env"
    inst = make_init(tmp_path)
    inst.env_path = _SymlinkEnv(target, exists=False)
    calls = []

    def fix():
        calls.append(1)
        return fix_ok, "msg"

    monkeypatch.setattr(inst, "fix_env_permissions", fix)
    inst._load_env_file()
    assert calls == [1]
    assert "COVPC_PLAIN" not in os.environ


@pytest.mark.parametrize(
    ("fix_ok", "access_seq"),
    [(True, [False, True]), (True, [False, False]), (False, [False])],
)
def test_load_env_symlink_unreadable(
    tmp_path, clean_env, monkeypatch, fix_ok, access_seq
):
    target = tmp_path / "t.env"
    target.write_text("COVPC_PLAIN=x\n")
    inst = make_init(tmp_path)
    inst.env_path = _SymlinkEnv(target)
    seq = list(access_seq)
    real_access = os.access

    def access(p, mode):
        if os.fspath(p) == os.fspath(target) and seq:
            return seq.pop(0)
        return real_access(p, mode)

    monkeypatch.setattr(os, "access", access)
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (fix_ok, "m"))
    inst._load_env_file()
    assert os.environ["COVPC_PLAIN"] == "x"
    assert seq == []


def test_auto_generate_missing_script(tmp_path, markers):
    assert make_init(tmp_path).auto_generate_secrets() is False


def _install_run(monkeypatch, result=None, exc=None):
    calls = []

    def run(cmd, **kw):
        calls.append((cmd, kw))
        if exc is not None and cmd[0] != "sync":
            raise exc
        if cmd[0] == "sync":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return result

    monkeypatch.setattr(subprocess, "run", run)
    return calls


def test_auto_generate_dry_run(tmp_path, monkeypatch, markers):
    inst = make_init(tmp_path)
    inst.generator_script.write_text("")
    calls = _install_run(
        monkeypatch, subprocess.CompletedProcess([], 0, "✅ ok\nplain\n", "")
    )
    assert inst.auto_generate_secrets(dry_run=True) is True
    cmd, kw = calls[0]
    assert cmd[-1] == "--dry-run"
    assert cmd[cmd.index("--env-file") + 1] == str(inst.env_path)
    assert kw["cwd"] == str(tmp_path)
    assert kw["env"]["PYTHONPATH"] == str(
        pathlib.Path(ei.__file__).resolve().parents[2]
    )
    assert len(calls) == 1


def test_auto_generate_reloads_env(tmp_path, clean_env, monkeypatch, markers):
    import time

    inst = make_init(tmp_path, "JWT_SECRET_KEY=generated\n")
    inst.generator_script.write_text("")
    clean_env.setenv("JWT_SECRET_KEY", "old")
    calls = _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(time, "sleep", lambda s: None)
    assert inst.auto_generate_secrets() is True
    assert [c[0] for c in calls][1] == ["sync"]
    assert os.environ["JWT_SECRET_KEY"] == "generated"


@pytest.mark.parametrize(
    ("result", "exc"),
    [
        (subprocess.CompletedProcess([], 1, "", "boom"), None),
        (None, subprocess.TimeoutExpired("x", 30)),
        (None, RuntimeError("crash")),
    ],
)
def test_auto_generate_failures(tmp_path, monkeypatch, result, exc, markers):
    inst = make_init(tmp_path)
    inst.generator_script.write_text("")
    _install_run(monkeypatch, result, exc)
    assert inst.auto_generate_secrets() is False


@pytest.fixture
def markers(tmp_path, monkeypatch):
    first_boot = tmp_path / "first-boot-completed"
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    real_path = pathlib.Path
    first_boot_source = str(ei.FIRST_BOOT_MARKER)

    def mapped(*args, **kw):
        if args and str(args[0]) == first_boot_source:
            return real_path(first_boot)
        return real_path(*args, **kw)

    monkeypatch.setattr(ei, "Path", mapped)
    monkeypatch.setattr(ei, "_data_subpath", lambda n: str(data_dir / n))
    monkeypatch.setattr(ei, "_security_init_logged", False)
    monkeypatch.setattr(ei, "IS_PRODUCTION", False)
    return types.SimpleNamespace(
        first_boot=first_boot, secrets=data_dir / ".secrets-generated"
    )


def _readiness(monkeypatch, inst, answers):
    seq = list(answers)

    def check():
        ready = seq.pop(0) if len(seq) > 1 else seq[0]
        return ready, {
            "missing_secrets": ["A"] if not ready else [],
            "weak_secrets": ["B"] if not ready else [],
        }

    monkeypatch.setattr(inst, "check_environment_readiness", check)


def test_ensure_ready_immediately(tmp_path, markers, monkeypatch):
    inst = make_init(tmp_path)
    _readiness(monkeypatch, inst, [True])
    assert inst.ensure_secure_environment() is True
    assert ei._security_init_logged is True
    assert inst.ensure_secure_environment() is True


def test_ensure_production_without_generation(tmp_path, markers, monkeypatch):
    monkeypatch.setattr(ei, "IS_PRODUCTION", True)
    inst = make_init(tmp_path)
    _readiness(monkeypatch, inst, [False])
    assert inst.ensure_secure_environment(auto_generate=False) is False


def test_ensure_no_generation_dev(tmp_path, markers, monkeypatch):
    inst = make_init(tmp_path)
    _readiness(monkeypatch, inst, [False])
    gen = []
    monkeypatch.setattr(inst, "auto_generate_secrets", lambda: gen.append(1))
    assert inst.ensure_secure_environment(auto_generate=False) is False
    assert gen == []


def test_ensure_first_boot_completed_blocks(tmp_path, markers, monkeypatch, clean_env):
    markers.first_boot.write_text("")
    inst = make_init(tmp_path)
    _readiness(monkeypatch, inst, [False])
    gen = []
    monkeypatch.setattr(inst, "auto_generate_secrets", lambda: gen.append(1))
    assert inst.ensure_secure_environment() is False
    assert gen == []


@pytest.mark.parametrize("second", [True, False])
def test_ensure_secrets_marker_reloads(
    tmp_path, markers, monkeypatch, clean_env, second
):
    markers.secrets.write_text("")
    clean_env.setenv("JWT_SECRET_KEY", "cached")
    inst = make_init(tmp_path)
    loads = []

    def load():
        loads.append(1)
        os.environ["JWT_SECRET_KEY"] = "reloaded"
        return True

    monkeypatch.setattr(inst, "_load_env_file", load)
    _readiness(monkeypatch, inst, [False, second])
    assert inst.ensure_secure_environment() is second
    assert loads == [1]
    assert os.environ["JWT_SECRET_KEY"] == ("reloaded" if second else "cached")


def test_ensure_generation_fails(tmp_path, markers, monkeypatch):
    inst = make_init(tmp_path)
    _readiness(monkeypatch, inst, [False])
    monkeypatch.setattr(inst, "auto_generate_secrets", lambda: False)
    assert inst.ensure_secure_environment() is False


def test_ensure_generation_ready_first_check(tmp_path, markers, monkeypatch):
    inst = make_init(tmp_path)
    _readiness(monkeypatch, inst, [False, True])
    monkeypatch.setattr(inst, "auto_generate_secrets", lambda: True)
    assert inst.ensure_secure_environment() is True


@pytest.mark.parametrize("final", [True, False])
def test_ensure_generation_retry(tmp_path, markers, monkeypatch, clean_env, final):
    import time

    clean_env.setenv("ENCRYPTION_KEY", "cached")
    monkeypatch.setattr(time, "sleep", lambda s: None)
    inst = make_init(tmp_path)
    loads = []

    def load():
        loads.append(1)
        os.environ["ENCRYPTION_KEY"] = "reloaded"
        return True

    monkeypatch.setattr(inst, "_load_env_file", load)
    monkeypatch.setattr(inst, "auto_generate_secrets", lambda: True)
    _readiness(monkeypatch, inst, [False, False, final])
    assert inst.ensure_secure_environment() is final
    assert loads == [1]
    assert os.environ["ENCRYPTION_KEY"] == ("reloaded" if final else "cached")


def test_fix_permissions_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(ei, "sys", types.SimpleNamespace(platform="win32"))
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False and "Windows" in msg


class _FakeLink:

    def __init__(self, exists=False, is_link=False, target=None, inside_api=False):
        self._exists = exists
        self._is_link = is_link
        self.target = target
        self.inside_api = inside_api
        self.ops = []
        self.parent = "/opt/gadnet"
        self.fail_symlink = False
        self.uid = 1000
        self.gid = 1000

    def exists(self):
        return self._exists

    def is_symlink(self):
        return self._is_link

    def is_relative_to(self, other):
        return self.inside_api

    def resolve(self):
        return self.target

    def unlink(self):
        self.ops.append("unlink")

    def symlink_to(self, target):
        if self.fail_symlink:
            raise OSError("ro fs")
        self.ops.append(("symlink_to", target))
        self.uid = self.gid = 0

    def lstat(self):
        return types.SimpleNamespace(
            st_uid=self.uid, st_gid=self.gid, st_mode=ei.stat.S_IFLNK | 0o777
        )

    def __fspath__(self):
        return "/opt/gadnet/.env"

    def __str__(self):
        return "/opt/gadnet/.env"


class _Pw:
    def __init__(self, name, uid, gid):
        self.pw_name = name
        self.pw_uid = uid
        self.pw_gid = gid


class _Gr:
    def __init__(self, name, gid, mem):
        self.gr_name = name
        self.gr_gid = gid
        self.gr_mem = mem


def _fake_pwd_grp(in_group=True, missing=False):
    users = {
        "gadnet": _Pw("gadnet", 1000, 1000 if in_group else 100),
        "root": _Pw("root", 0, 0),
    }
    groups = {
        "gadnet": _Gr("gadnet", 1000, ["gadnet"] if in_group else []),
        "users": _Gr("users", 100, []),
    }

    def getpwnam(n):
        if missing:
            raise KeyError(n)
        return users[n]

    def getgrnam(n):
        if missing:
            raise KeyError(n)
        return groups[n]

    pwd = types.SimpleNamespace(getpwnam=getpwnam)
    grp = types.SimpleNamespace(
        getgrnam=getgrnam,
        getgrall=lambda: list(groups.values()),
        getgrgid=lambda gid: groups["users"] if not in_group else groups["gadnet"],
    )
    return pwd, grp


def _patch_env_descriptors(monkeypatch, cfg, metadata, ops, with_metadata):
    real_fchmod, real_fchown, real_fstat = os.fchmod, os.fchown, os.fstat
    real_open, real_close = os.open, os.close
    repair_fds, opened_fds = set(), []

    def open_fd(path, *args, **kwargs):
        fd = real_open(path, *args, **kwargs)
        if str(path) == str(cfg):
            repair_fds.add(fd)
            opened_fds.append(fd)
        return fd

    def close_fd(fd):
        repair_fds.discard(fd)
        real_close(fd)

    def fstat(fd):
        observed = real_fstat(fd)
        return with_metadata(observed) if fd in repair_fds else observed

    def fchmod(fd, mode):
        if fd in repair_fds:
            ops.append(("chmod", mode))
            metadata["mode"] = mode
        else:
            real_fchmod(fd, mode)

    def fchown(fd, uid, gid):
        if fd in repair_fds:
            ops.append(("chown", uid, gid))
            metadata.update(uid=uid, gid=gid)
        else:
            real_fchown(fd, uid, gid)

    monkeypatch.setattr(os, "open", open_fd)
    monkeypatch.setattr(os, "close", close_fd)
    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr(os, "fchmod", fchmod)
    monkeypatch.setattr(os, "fchown", fchown)
    return types.SimpleNamespace(
        real_fchmod=real_fchmod,
        real_fstat=real_fstat,
        repair_fds=repair_fds,
        opened_fds=opened_fds,
    )


@pytest.fixture
def deploy(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("Linux deployment repair requires POSIX descriptor APIs")
    cfg = tmp_path / "etc-config.env"
    real_path = pathlib.Path
    metadata = {}

    def with_metadata(observed):
        result = list(observed)
        for name, index in (("mode", 0), ("uid", 4), ("gid", 5)):
            if name in metadata:
                result[index] = (
                    ei.stat.S_IFMT(result[index]) | metadata[name]
                    if name == "mode"
                    else metadata[name]
                )
        return os.stat_result(result)

    class ConfigPath(type(real_path())):
        def stat(self, *args, **kwargs):
            observed = super().stat(*args, **kwargs)
            return with_metadata(observed) if str(self) == str(cfg) else observed

    def mapped(*args, **kw):
        if args and str(args[0]) == "/etc/gadnet/config.env":
            return ConfigPath(cfg)
        return real_path(*args, **kw)

    monkeypatch.setattr(ei, "Path", mapped)
    monkeypatch.setattr(ei, "sys", types.SimpleNamespace(platform="linux"))
    ops = []
    real_chmod = os.chmod
    descriptors = _patch_env_descriptors(monkeypatch, cfg, metadata, ops, with_metadata)

    def chmod(path, mode):
        ops.append(("chmod", mode))
        if str(path) == str(cfg):
            metadata["mode"] = mode

    def chown(path, uid, gid):
        ops.append(("chown", uid, gid))
        if str(path) == str(cfg):
            metadata.update(uid=uid, gid=gid)

    monkeypatch.setattr(os, "chmod", chmod)
    monkeypatch.setattr(os, "chown", chown, raising=False)

    def lchown(path, uid, gid):
        ops.append(("lchown", uid, gid))
        if isinstance(path, _FakeLink):
            path.uid, path.gid = uid, gid

    monkeypatch.setattr(os, "lchown", lchown, raising=False)
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    return types.SimpleNamespace(
        cfg=cfg,
        ops=ops,
        mp=monkeypatch,
        metadata=metadata,
        real_chmod=real_chmod,
        **vars(descriptors),
    )


def _set_unix(monkeypatch, enabled=True, **kw):
    pwd, grp = _fake_pwd_grp(**kw)
    monkeypatch.setattr(ei, "HAS_UNIX_PERMS", enabled)
    monkeypatch.setattr(ei, "pwd", pwd)
    monkeypatch.setattr(ei, "grp", grp)


def test_fix_dev_env_missing(tmp_path, deploy):
    link = _FakeLink()
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False and "not found" in msg


def test_fix_dev_env_readable_and_unreadable(tmp_path, deploy):
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", _FakeLink())
    inst = make_init(tmp_path, "A=1\n")
    assert inst.fix_env_permissions() == (True, "Development .env is readable")
    deploy.mp.setattr(os, "access", lambda p, m: False)
    ok, msg = inst.fix_env_permissions()
    assert ok is False and "chmod 600" in msg
    assert "owns the file" in msg
    assert "chmod 644" not in msg


def test_fix_deploy_all_fixed_as_root(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=False, is_link=True)
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp, in_group=False)
    run_calls = []

    def run(cmd, **kwargs):
        run_calls.append(cmd)
        ei.grp.getgrnam("gadnet").gr_mem.append("gadnet")
        return subprocess.CompletedProcess(cmd, 0)

    deploy.mp.setattr(subprocess, "run", run)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is True, msg
    assert run_calls == [["usermod", "-a", "-G", "gadnet", "gadnet"]]
    assert ("chown", 0, 1000) in deploy.ops
    assert ("lchown", 1000, 1000) in deploy.ops
    assert link.ops == ["unlink", ("symlink_to", deploy.cfg)]


def test_fix_deploy_usermod_fails_and_chmod_error(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, target=deploy.cfg),
    )
    _set_unix(deploy.mp, in_group=False)

    def run(cmd, **k):
        raise subprocess.CalledProcessError(1, cmd, stderr=b"usermod: denied")

    def chmod(p, m):
        raise OSError("ro")

    deploy.mp.setattr(subprocess, "run", run)
    deploy.mp.setattr(os, "fchmod", chmod)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "usermod: denied" in msg and "Failed to fix" in msg


def test_fix_deploy_not_root(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=False)
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    deploy.mp.setattr(os, "geteuid", lambda: 1000, raising=False)
    deploy.mp.setattr(os, "access", lambda p, m: False)
    _set_unix(deploy.mp, in_group=False)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "sudo usermod" in msg
    assert "sudo chmod 640" in msg
    assert "sudo ln -sf" in msg
    assert link.ops == []


def test_fix_deploy_user_missing_and_config_missing(tmp_path, deploy):
    link = _FakeLink(exists=True, is_link=True, target=deploy.cfg)
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp, missing=True)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "does not exist" in msg


def test_fix_deploy_lookup_fails_for_ownership(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, target=deploy.cfg),
    )
    _set_unix(deploy.mp, missing=True)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert "User/group lookup failed" in msg


def test_fix_deploy_refuses_api_symlink(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, inside_api=True),
    )
    _set_unix(deploy.mp, enabled=False)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False and "Refusing" in msg


def test_fix_deploy_symlink_windows_like_and_failure(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=False)
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp, enabled=False)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is True and "(Windows)" in msg
    link.fail_symlink = True
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False and "Failed to create symlink" in msg


def test_fix_deploy_symlink_lchown_error(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", _FakeLink(exists=False))
    _set_unix(deploy.mp)

    def lchown(p, u, g):
        raise OSError("no")

    deploy.mp.setattr(os, "lchown", lchown, raising=False)
    os.chmod(deploy.cfg, 0o640)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "Failed to set symlink ownership" in msg


def test_fix_deploy_wrong_symlink_target(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=True, is_link=True, target=tmp_path / "other")
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert "Fixed symlink target" in msg
    assert link.ops == ["unlink", ("symlink_to", deploy.cfg)]
    link.ops.clear()
    deploy.mp.setattr(os, "geteuid", lambda: 1000, raising=False)
    deploy.mp.setattr(os, "access", lambda p, m: False)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert "points to wrong target" in msg
    assert link.ops == []


def test_fix_deploy_wrong_target_relink_fails(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=True, is_link=True, target=tmp_path / "other")
    link.fail_symlink = True
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp, enabled=False)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert "Failed to fix symlink target" in msg


def test_fix_deploy_nothing_to_do(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=True, is_link=True, target=deploy.cfg.resolve())
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp, enabled=False)
    assert make_init(tmp_path).fix_env_permissions() == (
        True,
        "No permission issues detected",
    )


def test_fix_unexpected_exception(tmp_path, deploy):
    class Broken(_FakeLink):
        def exists(self):
            raise RuntimeError("weird")

    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", Broken())
    deploy.mp.setattr(ei, "Path", lambda *a: Broken())
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False and "weird" in msg


def test_module_sys_is_restored():
    assert ei.sys is sys


def test_fix_deploy_partial_fix(tmp_path, deploy):
    link = _FakeLink(exists=True, is_link=True, target=deploy.cfg)
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp, in_group=False)

    def run(cmd, **kwargs):
        ei.grp.getgrnam("gadnet").gr_mem.append("gadnet")
        return subprocess.CompletedProcess(cmd, 0)

    deploy.mp.setattr(subprocess, "run", run)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "Some issues fixed" in msg
    assert "Added gadnet user to gadnet group" in msg
    assert "does not exist" in msg


@pytest.mark.parametrize("retry", [False, True])
def test_env_read_retry_preserves_process_overrides_and_file_secrets(
    tmp_path, clean_env, monkeypatch, retry
):
    clean_env.setenv("COVPC_KEEP", "process-setting")
    clean_env.setenv("JWT_SECRET_KEY", "stale-secret")
    inst = make_init(
        tmp_path,
        'COVPC_KEEP=file-setting\nJWT_SECRET_KEY=file-secret\nCOVPC_PLAIN=plain # comment\nCOVPC_QUOTED="quoted # value"\n',
    )
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (True, "ok"))
    if retry:
        _deny_first_open(monkeypatch)
    inst._load_env_file()
    assert os.environ["COVPC_KEEP"] == "process-setting"
    assert os.environ["JWT_SECRET_KEY"] == "file-secret"
    assert os.environ["COVPC_PLAIN"] == "plain"
    assert os.environ["COVPC_QUOTED"] == "quoted # value"


@pytest.mark.parametrize(
    "bad_line", ["API_SECRET_KEY=", "=invalid-name", "API_SECRET_KEY=bad\x00value"]
)
def test_late_invalid_env_line_cannot_publish_partial_values(
    tmp_path, clean_env, bad_line
):
    clean_env.setenv("JWT_SECRET_KEY", "previous-secret")
    inst = make_init(
        tmp_path, f"JWT_SECRET_KEY=new-secret\nCOVPC_PLAIN=new-setting\n{bad_line}\n"
    )
    inst._load_env_file()
    assert os.environ["JWT_SECRET_KEY"] == "previous-secret"
    assert "COVPC_PLAIN" not in os.environ


def test_env_publication_failure_restores_previous_and_absent_values(
    tmp_path, clean_env, monkeypatch
):
    clean_env.setenv("JWT_SECRET_KEY", "")
    inst = make_init(
        tmp_path,
        "JWT_SECRET_KEY=new-secret\nCOVPC_PLAIN=new-setting\nAPI_SECRET_KEY=new-api\n",
    )
    original = ei._set_env_secret

    def publish(name, value):
        original(name, value)
        if name == "API_SECRET_KEY":
            raise RuntimeError("publication failed after assignment")

    monkeypatch.setattr(ei, "_set_env_secret", publish)
    inst._load_env_file()
    assert os.environ["JWT_SECRET_KEY"] == ""
    assert "COVPC_PLAIN" not in os.environ
    assert "API_SECRET_KEY" not in os.environ


def test_production_invalid_env_aborts_without_leaking_payload(
    tmp_path, clean_env, monkeypatch, caplog
):
    payload = "SensitivePayload8Z"
    inst = make_init(tmp_path, "COVPC_PLAIN=new-setting\n")
    monkeypatch.setattr(ei, "IS_PRODUCTION", True)

    def fail():
        raise ValueError(payload)

    monkeypatch.setattr(inst, "_read_env_file", fail)
    with pytest.raises(RuntimeError, match="environment file") as error:
        inst._load_env_file()
    assert payload not in str(error.value)
    assert payload not in caplog.text


def test_staged_env_read_preserves_duplicate_precedence(tmp_path, clean_env):
    inst = make_init(
        tmp_path,
        "JWT_SECRET_KEY=first\nJWT_SECRET_KEY=last\nCOVPC_PLAIN=first\nCOVPC_PLAIN=\n",
    )
    inst._load_env_file()
    assert os.environ["JWT_SECRET_KEY"] == "last"
    assert os.environ["COVPC_PLAIN"] == "first"


def test_late_stream_error_does_not_publish_or_log_payload(
    tmp_path, clean_env, monkeypatch, caplog
):
    payload = "SensitiveStreamPayload8Z"
    inst = make_init(tmp_path, "COVPC_PLAIN=unused\n")

    class BrokenStream:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def __iter__(self):
            yield "COVPC_PLAIN=new-setting\n"
            raise OSError(payload)

    monkeypatch.setattr(ei, "open", lambda *args: BrokenStream(), raising=False)
    inst._load_env_file()
    assert "COVPC_PLAIN" not in os.environ
    assert payload not in caplog.text


def test_retry_failure_redacts_exception_payload(
    tmp_path, clean_env, monkeypatch, caplog
):
    payload = "SensitiveRetryPayload8Z"
    inst = make_init(tmp_path, "COVPC_PLAIN=v\n")
    calls = []

    def read():
        calls.append(1)
        if len(calls) == 1:
            raise PermissionError("denied")
        raise ValueError(payload)

    monkeypatch.setattr(inst, "_read_env_file", read)
    monkeypatch.setattr(inst, "fix_env_permissions", lambda: (True, "ok"))
    with pytest.raises(PermissionError, match="after permission fix") as error:
        inst._load_env_file()
    assert payload not in str(error.value)
    assert payload not in caplog.text


def test_cancelled_env_publication_restores_captured_state(
    tmp_path, clean_env, monkeypatch
):
    from asyncio import CancelledError

    clean_env.setenv("JWT_SECRET_KEY", "previous-secret")
    inst = make_init(tmp_path, "JWT_SECRET_KEY=new-secret\nCOVPC_PLAIN=new-setting\n")
    original = ei._set_env_secret

    def publish(name, value):
        original(name, value)
        if name == "COVPC_PLAIN":
            raise CancelledError()

    monkeypatch.setattr(ei, "_set_env_secret", publish)
    with pytest.raises(CancelledError):
        inst._load_env_file()
    assert os.environ["JWT_SECRET_KEY"] == "previous-secret"
    assert "COVPC_PLAIN" not in os.environ


@pytest.mark.parametrize("failure", [OSError, RuntimeError])
def test_env_restore_attempts_other_keys_after_one_failure(monkeypatch, failure):
    from types import SimpleNamespace

    class RestoreFailure(dict):
        def __setitem__(self, key, value):
            if key == "BROKEN":
                raise failure("restore denied")
            super().__setitem__(key, value)

    environment = RestoreFailure(BROKEN="new", OTHER="new", REMOVED="new")
    monkeypatch.setattr(ei, "os", SimpleNamespace(environ=environment))
    with pytest.raises(RuntimeError, match="could not be restored"):
        ei._restore_env_values({"BROKEN": "old", "OTHER": "old", "REMOVED": None})
    assert environment["OTHER"] == "old"
    assert "REMOVED" not in environment


def test_failed_env_restoration_aborts_even_development(tmp_path, monkeypatch):
    from types import SimpleNamespace

    class FailedRestore(dict):
        def __setitem__(self, key, value):
            if key == "API_SECRET_KEY" or (
                key == "JWT_SECRET_KEY" and value == "previous"
            ):
                raise OSError("synthetic environment failure")
            super().__setitem__(key, value)

    environment = FailedRestore(JWT_SECRET_KEY="previous")
    inst = make_init(
        tmp_path, "JWT_SECRET_KEY=new\nCOVPC_PLAIN=new\nAPI_SECRET_KEY=new-api\n"
    )
    monkeypatch.setattr(ei, "os", SimpleNamespace(environ=environment))
    monkeypatch.setattr(ei, "IS_PRODUCTION", False)
    with pytest.raises(RuntimeError, match="could not be restored"):
        inst._load_env_file()
    assert "COVPC_PLAIN" not in environment
    assert "API_SECRET_KEY" not in environment


def test_marker_reload_invalid_file_restores_previous_process(
    tmp_path, markers, clean_env
):
    markers.secrets.write_text("")
    previous = {name: f"cached-{name}" for name in CRIT}
    for name, value in previous.items():
        clean_env.setenv(name, value)
    inst = make_init(tmp_path, "JWT_SECRET_KEY=new-value\nCOVPC_PLAIN=new-setting\n")
    assert inst.ensure_secure_environment() is False
    assert {name: os.environ.get(name) for name in CRIT} == previous
    assert "COVPC_PLAIN" not in os.environ


def test_marker_reload_exception_restores_previous_process(
    tmp_path, markers, clean_env, monkeypatch
):
    markers.secrets.write_text("")
    clean_env.setenv("JWT_SECRET_KEY", "cached")
    clean_env.setenv("ENCRYPTION_KEY", "")
    inst = make_init(tmp_path)

    def fail():
        os.environ["COVPC_PLAIN"] = "partial"
        raise OSError("reload failed")

    monkeypatch.setattr(inst, "_load_env_file", fail)
    with pytest.raises(OSError):
        inst.ensure_secure_environment()
    assert os.environ["JWT_SECRET_KEY"] == "cached"
    assert os.environ["ENCRYPTION_KEY"] == ""
    assert "COVPC_PLAIN" not in os.environ


def test_generation_retry_invalid_result_restores_original_process(
    tmp_path, markers, clean_env, monkeypatch
):
    import time

    clean_env.setenv("ENCRYPTION_KEY", "cached")
    inst = make_init(tmp_path, "JWT_SECRET_KEY=new-value\nCOVPC_PLAIN=new-setting\n")
    monkeypatch.setattr(time, "sleep", lambda delay: None)
    monkeypatch.setattr(inst, "auto_generate_secrets", lambda: True)
    _readiness(monkeypatch, inst, [False, False, False])
    assert inst.ensure_secure_environment() is False
    assert os.environ["ENCRYPTION_KEY"] == "cached"
    assert "JWT_SECRET_KEY" not in os.environ
    assert "COVPC_PLAIN" not in os.environ


def test_generator_bad_reload_does_not_erase_previous_process(
    tmp_path, clean_env, monkeypatch, markers
):
    import time

    clean_env.setenv("JWT_SECRET_KEY", "cached")
    inst = make_init(tmp_path, "COVPC_PLAIN=new-setting\nAPI_SECRET_KEY=\n")
    inst.generator_script.write_text("")
    _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(time, "sleep", lambda delay: None)
    assert inst.auto_generate_secrets() is False
    assert os.environ["JWT_SECRET_KEY"] == "cached"
    assert "COVPC_PLAIN" not in os.environ


def test_generation_validation_exception_restores_original_process(
    tmp_path, markers, clean_env, monkeypatch
):
    clean_env.setenv("JWT_SECRET_KEY", "cached")
    inst = make_init(tmp_path)
    checks = []

    def check():
        checks.append(1)
        if len(checks) == 1:
            return False, {"missing_secrets": [], "weak_secrets": ["JWT_SECRET_KEY"]}
        raise RuntimeError("readiness failed")

    def generate():
        os.environ["JWT_SECRET_KEY"] = "generated"
        return True

    monkeypatch.setattr(inst, "check_environment_readiness", check)
    monkeypatch.setattr(inst, "auto_generate_secrets", generate)
    with pytest.raises(RuntimeError, match="readiness failed"):
        inst.ensure_secure_environment()
    assert os.environ["JWT_SECRET_KEY"] == "cached"


@pytest.mark.parametrize("marker", [False, True])
def test_successful_reload_keeps_new_file_secrets(
    tmp_path, markers, clean_env, monkeypatch, marker
):
    import time

    for name in CRIT:
        clean_env.setenv(name, f"cached-{name}")
    fresh = strong_env()
    inst = make_init(
        tmp_path,
        "".join(f"{name}={value}\n" for name, value in fresh.items())
        + "COVPC_PLAIN=new-setting\n",
    )
    if marker:
        markers.secrets.write_text("")
    else:
        inst.generator_script.write_text("")
        _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
        monkeypatch.setattr(time, "sleep", lambda delay: None)
    assert inst.ensure_secure_environment() is True
    assert {name: os.environ.get(name) for name in CRIT} == fresh
    assert os.environ["COVPC_PLAIN"] == "new-setting"


def test_generator_does_not_swallow_unconfirmed_restoration(
    tmp_path, monkeypatch, markers
):
    import time

    inst = make_init(tmp_path)
    inst.generator_script.write_text("")
    _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(time, "sleep", lambda delay: None)

    def fail():
        raise ei._EnvironmentRollbackError("previous state could not be restored")

    monkeypatch.setattr(inst, "_reload_env_file", fail)
    with pytest.raises(RuntimeError, match="could not be restored"):
        inst.auto_generate_secrets()


def test_cancelled_marker_reload_restores_cleared_secrets(
    tmp_path, markers, clean_env, monkeypatch
):
    from asyncio import CancelledError

    markers.secrets.write_text("")
    clean_env.setenv("JWT_SECRET_KEY", "cached")
    inst = make_init(tmp_path)

    def cancel():
        raise CancelledError()

    monkeypatch.setattr(inst, "_load_env_file", cancel)
    with pytest.raises(CancelledError):
        inst.ensure_secure_environment()
    assert os.environ["JWT_SECRET_KEY"] == "cached"


@pytest.mark.parametrize("ack", [False, None])
def test_reload_needs_file_ack_even_if_current_readiness_passes(
    tmp_path, clean_env, monkeypatch, ack
):
    clean_env.setenv("JWT_SECRET_KEY", "cached")
    inst = make_init(tmp_path)
    monkeypatch.setattr(inst, "_load_env_file", lambda: ack)
    monkeypatch.setattr(inst, "check_environment_readiness", lambda: (True, {}))
    assert inst._reload_and_validate_env()[0] is False
    assert os.environ["JWT_SECRET_KEY"] == "cached"


def test_incomplete_generated_file_restores_state_before_generation(
    tmp_path, markers, clean_env, monkeypatch
):
    import time

    previous = {name: f"cached-{name}" for name in CRIT}
    for name, value in previous.items():
        clean_env.setenv(name, value)
    inst = make_init(tmp_path, "JWT_SECRET_KEY=new-value\nCOVPC_PLAIN=new-setting\n")
    inst.generator_script.write_text("")
    _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    monkeypatch.setattr(time, "sleep", lambda delay: None)
    assert inst.ensure_secure_environment() is False
    assert {name: os.environ.get(name) for name in CRIT} == previous
    assert "COVPC_PLAIN" not in os.environ


@pytest.mark.parametrize("marker", ["first_boot", "secrets"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_direct_generation_respects_deployment_markers(
    tmp_path, markers, clean_env, monkeypatch, marker, dry_run
):
    getattr(markers, marker).write_text("")
    clean_env.setenv("JWT_SECRET_KEY", "cached")
    inst = make_init(tmp_path, "JWT_SECRET_KEY=file-value\n")
    before = inst.env_path.read_bytes()
    inst.generator_script.write_text("")
    calls = _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    assert inst.auto_generate_secrets(dry_run=dry_run) is dry_run
    assert len(calls) == (1 if dry_run else 0)
    if dry_run:
        assert calls[0][0][-1] == "--dry-run"
    assert inst.env_path.read_bytes() == before
    assert os.environ["JWT_SECRET_KEY"] == "cached"


@pytest.mark.parametrize("failure", [PermissionError, OSError])
def test_generation_denies_unknown_marker_state(
    tmp_path, markers, clean_env, monkeypatch, failure
):
    inst = make_init(tmp_path, "JWT_SECRET_KEY=file-value\n")
    inst.generator_script.write_text("")
    original_path = ei.Path

    class UnknownMarker:
        def lstat(self):
            raise failure("marker inaccessible")

    def path(value):
        if str(value) == str(ei.FIRST_BOOT_MARKER):
            return UnknownMarker()
        return original_path(value)

    monkeypatch.setattr(ei, "Path", path)
    calls = _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    assert inst.auto_generate_secrets() is False
    assert len(calls) == 0


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink marker semantics")
def test_generation_treats_dangling_marker_as_existing(tmp_path, markers, monkeypatch):
    markers.secrets.symlink_to(tmp_path / "absent-marker-target")
    inst = make_init(tmp_path)
    inst.generator_script.write_text("")
    calls = _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    assert inst.auto_generate_secrets() is False
    assert len(calls) == 0


def test_generation_uses_configured_first_boot_marker(tmp_path, markers, monkeypatch):
    configured = tmp_path / "configured-first-boot-marker"
    configured.write_text("")
    monkeypatch.setattr(ei, "FIRST_BOOT_MARKER", str(configured))
    inst = make_init(tmp_path)
    inst.generator_script.write_text("")
    calls = _install_run(monkeypatch, subprocess.CompletedProcess([], 0, "", ""))
    assert inst.auto_generate_secrets() is False
    assert len(calls) == 0


@pytest.mark.parametrize("entry_kind", ["file", "directory"])
def test_fix_deploy_rejects_existing_non_symlink(tmp_path, deploy, entry_kind):
    deploy.cfg.write_text("A=canonical\n")
    entry = tmp_path / "deployment.env"
    if entry_kind == "file":
        entry.write_text("A=stale\n")
    else:
        entry.mkdir()
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", entry)
    _set_unix(deploy.mp, enabled=False)

    ok, msg = make_init(tmp_path).fix_env_permissions()

    assert ok is False
    assert "not a symlink" in msg
    assert deploy.ops == []
    assert not entry.is_symlink()
    assert deploy.cfg.read_text() == "A=canonical\n"
    if entry_kind == "file":
        assert entry.read_text() == "A=stale\n"
    else:
        assert entry.is_dir()


@pytest.mark.parametrize("outcome", ["denied", "noop", "applied"])
def test_fix_existing_symlink_checks_and_confirms_ownership(tmp_path, deploy, outcome):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=True, is_link=True, target=deploy.cfg.resolve())
    link.uid = link.gid = 0
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp)
    calls = []

    def lchown(path, uid, gid):
        calls.append((path, uid, gid))
        if outcome == "denied":
            raise PermissionError("denied")
        if outcome == "applied":
            link.uid, link.gid = uid, gid

    deploy.mp.setattr(os, "lchown", lchown, raising=False)
    inst = make_init(tmp_path)
    ok, msg = inst.fix_env_permissions()
    assert ok is (outcome == "applied"), msg
    assert len(calls) == 1
    assert calls[0][1:] == (1000, 1000)
    assert link.ops == []
    assert inst.fix_env_permissions()[0] is (outcome == "applied")
    assert len(calls) == (1 if outcome == "applied" else 2)


def test_fix_symlink_retry_keeps_failed_owner_visible(tmp_path, deploy):
    deploy.cfg.write_text("A=1")

    class Link(_FakeLink):
        def symlink_to(self, target):
            super().symlink_to(target)
            self._exists = self._is_link = True
            self.target = target.resolve()
            self.uid = self.gid = 0

    link = Link()
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp)
    calls = []

    def denied(*args):
        calls.append(1)
        raise PermissionError("denied")

    deploy.mp.setattr(os, "lchown", denied, raising=False)
    inst = make_init(tmp_path)
    assert inst.fix_env_permissions()[0] is False
    assert inst.fix_env_permissions()[0] is False
    assert len(calls) == 2
    assert link.ops == [("symlink_to", deploy.cfg)]


@pytest.mark.parametrize("inspection", [1, 2])
@pytest.mark.parametrize("failure", ["denied", "replaced"])
def test_fix_symlink_owner_rejects_failed_inspection(
    tmp_path, deploy, inspection, failure
):
    deploy.cfg.write_text("A=1")

    class Link(_FakeLink):
        reads = 0

        def lstat(self):
            self.reads += 1
            if self.reads == inspection:
                if failure == "denied":
                    raise PermissionError("metadata unavailable")
                return types.SimpleNamespace(
                    st_mode=ei.stat.S_IFREG, st_uid=0, st_gid=0
                )
            return super().lstat()

    link = Link(exists=True, is_link=True, target=deploy.cfg.resolve())
    link.uid = link.gid = 0
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "Failed to set symlink ownership" in msg
    assert len([op for op in deploy.ops if op[0] == "lchown"]) == inspection - 1
    assert link.ops == []


@pytest.mark.parametrize("existing", [False, True])
def test_fix_created_or_retargeted_symlink_requires_owner_readback(
    tmp_path, deploy, existing
):
    deploy.cfg.write_text("A=1")
    link = _FakeLink(exists=existing, is_link=existing, target=tmp_path / "other")
    deploy.mp.setattr(ei, "_DEPLOYMENT_ENV_SYMLINK", link)
    _set_unix(deploy.mp)
    deploy.mp.setattr(os, "lchown", lambda *args: None, raising=False)

    ok, msg = make_init(tmp_path).fix_env_permissions()

    assert ok is False
    assert "ownership change was not confirmed" in msg
    assert "Created symlink" not in msg
    assert "Fixed symlink target" not in msg
    assert ("symlink_to", deploy.cfg) in link.ops


@pytest.mark.parametrize("noop", ["fchmod", "fchown"])
def test_env_file_repair_requires_confirmed_mode_and_owner(tmp_path, deploy, noop):
    deploy.cfg.write_text("A=1")
    deploy.metadata.update(mode=0o644, uid=1234, gid=1234)
    deploy.mp.setattr(os, noop, lambda *args: None)
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, target=deploy.cfg.resolve()),
    )
    _set_unix(deploy.mp)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "not confirmed" in msg
    assert "Set permissions on" not in msg
    assert "Set ownership on" not in msg


@pytest.mark.parametrize("kind", ["directory", "symlink"])
def test_env_file_repair_refuses_nonregular_config(tmp_path, deploy, kind):
    if kind == "directory":
        deploy.cfg.mkdir()
    else:
        target = tmp_path / "other-config"
        target.write_text("A=original")
        try:
            deploy.cfg.symlink_to(target)
        except OSError:
            pytest.skip("symlink creation unavailable")
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, target=deploy.cfg.resolve()),
    )
    _set_unix(deploy.mp)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "not a regular file" in msg
    assert not any(op[0] in {"chmod", "chown"} for op in deploy.ops)
    if kind == "symlink":
        assert target.read_text() == "A=original"


def test_env_file_repair_rejects_unreadable_confirmation(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    deploy.metadata.update(mode=0o644, uid=1234, gid=1234)
    mapped_type = type(ei.Path("/etc/gadnet/config.env"))
    original_lstat = mapped_type.lstat
    reads = []

    def lstat(path, *args, **kwargs):
        reads.append(1)
        if len(reads) == 2:
            raise PermissionError("metadata unavailable")
        return original_lstat(path, *args, **kwargs)

    deploy.mp.setattr(mapped_type, "lstat", lstat)
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, target=deploy.cfg.resolve()),
    )
    _set_unix(deploy.mp)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is False
    assert "metadata unavailable" in msg
    assert "Set permissions on" not in msg
    assert "Set ownership on" not in msg


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode readback")
def test_env_file_repair_confirms_real_temporary_file_mode(tmp_path, deploy):
    deploy.cfg.write_text("A=1")
    deploy.real_chmod(deploy.cfg, 0o644)
    deploy.mp.setattr(os, "fchmod", deploy.real_fchmod)
    deploy.mp.setattr(
        ei,
        "_DEPLOYMENT_ENV_SYMLINK",
        _FakeLink(exists=True, is_link=True, target=deploy.cfg.resolve()),
    )
    _set_unix(deploy.mp)
    ok, msg = make_init(tmp_path).fix_env_permissions()
    assert ok is True, msg
    assert ei.stat.S_IMODE(deploy.cfg.stat().st_mode) == 0o640
    assert deploy.cfg.read_text() == "A=1"


@pytest.mark.parametrize("outcome", ["noop", "missing", "unavailable", "applied"])
def test_env_group_repair_requires_confirmed_membership(tmp_path, deploy, outcome):
    _set_unix(deploy.mp, in_group=False)
    original_group = ei.grp.getgrnam
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if outcome == "applied":
            original_group("gadnet").gr_mem.append("gadnet")
        elif outcome in {"missing", "unavailable"}:

            def broken(name):
                if outcome == "missing":
                    raise KeyError(name)
                raise OSError("group database unavailable")

            deploy.mp.setattr(ei.grp, "getgrnam", broken)
        return subprocess.CompletedProcess(cmd, 0)

    deploy.mp.setattr(subprocess, "run", run)
    fixed, remaining = [], []
    inst = make_init(tmp_path)
    inst._fix_env_group(fixed, remaining)
    assert len(calls) == 1
    if outcome == "applied":
        assert fixed == ["Added gadnet user to gadnet group"]
        assert remaining == []
        inst._fix_env_group([], [])
        assert len(calls) == 1
    else:
        assert fixed == []
        assert remaining


@pytest.mark.parametrize("membership", ["primary", "supplementary"])
def test_env_group_repair_preserves_existing_membership(tmp_path, deploy, membership):
    _set_unix(deploy.mp, in_group=False)
    group = ei.grp.getgrnam("gadnet")
    if membership == "primary":
        ei.pwd.getpwnam("gadnet").pw_gid = group.gr_gid
    else:
        group.gr_mem.append("gadnet")

    def unexpected(*args, **kwargs):
        pytest.fail("Existing group membership must not trigger usermod")

    deploy.mp.setattr(subprocess, "run", unexpected)
    fixed, remaining = [], []
    make_init(tmp_path)._fix_env_group(fixed, remaining)
    assert fixed == remaining == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor and link semantics")
@pytest.mark.parametrize("replacement", ["symlink", "regular"])
def test_env_permission_repair_does_not_mutate_replacement(
    tmp_path, deploy, replacement
):
    deploy.cfg.write_text("A=original")
    victim = tmp_path / "other-sensitive-file"
    victim.write_text("A=keep-private")
    deploy.real_chmod(deploy.cfg, 0o644)
    deploy.real_chmod(victim, 0o600)
    deploy.metadata.update(uid=0, gid=1000)
    original = tmp_path / "original-config"
    real_fchmod = deploy.real_fchmod
    swaps = []

    def swap():
        if not swaps:
            swaps.append(1)
            deploy.cfg.rename(original)
            if replacement == "symlink":
                deploy.cfg.symlink_to(victim)
            else:
                os.link(victim, deploy.cfg)

    def chmod(path, mode):
        swap()
        deploy.real_chmod(path, mode)

    def fchmod(fd, mode):
        swap()
        real_fchmod(fd, mode)

    deploy.mp.setattr(os, "chmod", chmod)
    deploy.mp.setattr(os, "fchmod", fchmod)
    _set_unix(deploy.mp)
    fixed, remaining = [], []
    make_init(tmp_path)._fix_env_file_permissions(
        ei.Path("/etc/gadnet/config.env"), fixed, remaining
    )

    assert swaps == [1]
    assert ei.stat.S_IMODE(victim.stat().st_mode) == 0o600
    assert victim.read_text() == "A=keep-private"
    assert ei.stat.S_IMODE(original.stat().st_mode) == 0o640
    assert remaining
    assert fixed == []


@pytest.mark.parametrize("replacement", ["symlink", "regular", "fifo"])
def test_env_descriptor_rejects_replacement_before_open(tmp_path, deploy, replacement):
    deploy.cfg.write_text("A=original")
    victim = tmp_path / "other-sensitive-file"
    victim.write_text("A=keep-private")
    deploy.real_chmod(deploy.cfg, 0o644)
    deploy.real_chmod(victim, 0o600)
    deploy.metadata.update(uid=0, gid=1000)
    original = tmp_path / "original-config"
    open_fd = os.open
    swaps = []

    def open_replacement(path, *args, **kwargs):
        if str(path) == str(deploy.cfg):
            swaps.append(1)
            deploy.cfg.rename(original)
            if replacement == "symlink":
                deploy.cfg.symlink_to(victim)
            elif replacement == "regular":
                os.link(victim, deploy.cfg)
            else:
                os.mkfifo(deploy.cfg)
        return open_fd(path, *args, **kwargs)

    deploy.mp.setattr(os, "open", open_replacement)
    _set_unix(deploy.mp)
    fixed, remaining = [], []
    make_init(tmp_path)._fix_env_file_permissions(
        ei.Path("/etc/gadnet/config.env"), fixed, remaining
    )
    assert swaps == [1]
    assert remaining
    assert fixed == []
    assert ei.stat.S_IMODE(original.stat().st_mode) == 0o644
    assert ei.stat.S_IMODE(victim.stat().st_mode) == 0o600
    assert deploy.repair_fds == set()
    for fd in deploy.opened_fds:
        with pytest.raises(OSError):
            deploy.real_fstat(fd)


@pytest.mark.parametrize("fault", [None, "fchmod", "fchown", "first_stat", "last_stat"])
def test_env_descriptor_is_closed_after_success_or_failure(tmp_path, deploy, fault):
    deploy.cfg.write_text("A=1")
    deploy.metadata.update(mode=0o644, uid=1234, gid=1234)

    def denied(*args):
        raise PermissionError("descriptor operation denied")

    if fault in {"fchmod", "fchown"}:
        deploy.mp.setattr(os, fault, denied)
    elif fault in {"first_stat", "last_stat"}:
        fstat = os.fstat
        reads = []

        def checked_fstat(fd):
            if fd in deploy.repair_fds:
                reads.append(1)
                if len(reads) == (1 if fault == "first_stat" else 2):
                    raise PermissionError("descriptor metadata unavailable")
            return fstat(fd)

        deploy.mp.setattr(os, "fstat", checked_fstat)

    _set_unix(deploy.mp)
    fixed, remaining = [], []
    make_init(tmp_path)._fix_env_file_permissions(
        ei.Path("/etc/gadnet/config.env"), fixed, remaining
    )
    assert bool(remaining) is (fault is not None)
    assert bool(fixed) is (fault is None)
    assert len(deploy.opened_fds) == 1
    assert deploy.repair_fds == set()
    with pytest.raises(OSError):
        deploy.real_fstat(deploy.opened_fds[0])


@pytest.mark.parametrize("field,value", [("mode", 0o644), ("uid", 1234), ("gid", 1234)])
def test_env_descriptor_rejects_latest_path_metadata_change(
    tmp_path, deploy, field, value
):
    deploy.cfg.write_text("A=1")
    deploy.metadata.update(mode=0o644, uid=1234, gid=1234)
    mapped_type = type(ei.Path("/etc/gadnet/config.env"))
    original_lstat = mapped_type.lstat
    reads = []

    def changed_lstat(path, *args, **kwargs):
        reads.append(1)
        if len(reads) == 2:
            deploy.metadata[field] = value
        return original_lstat(path, *args, **kwargs)

    deploy.mp.setattr(mapped_type, "lstat", changed_lstat)
    _set_unix(deploy.mp)
    fixed, remaining = [], []
    make_init(tmp_path)._fix_env_file_permissions(
        ei.Path("/etc/gadnet/config.env"), fixed, remaining
    )
    assert remaining
    assert fixed == []
    assert deploy.repair_fds == set()
