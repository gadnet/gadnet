from enum import Enum, auto
from threading import Lock

from ..infrastructure.logging.logger_factory import get_module_logger


class StartupPhase(Enum):

    NOT_STARTED = auto()
    ENV_LOADING = auto()
    ENV_LOADED = auto()
    CONFIG_INITIALIZING = auto()
    CONFIG_READY = auto()
    RUNNING = auto()


class StartupStateManager:

    def __init__(self):
        self._current_phase = StartupPhase.NOT_STARTED
        self._lock = Lock()
        self._phase_history = []

    def set_phase(self, phase: StartupPhase) -> None:
        with self._lock:
            if self._current_phase.value > phase.value:
                get_module_logger(__name__).debug(
                    f"Module re-import detected: skipping {phase.name} "
                    f"(already at {self._current_phase.name})"
                )
                return

            if self._current_phase == phase:
                return

            if not self._is_valid_transition(self._current_phase, phase):
                raise RuntimeError(
                    f"Invalid startup phase transition: {self._current_phase.name} -> {phase.name}. "
                    f"Phases must be sequential. Current history: {[p.name for p in self._phase_history]}"
                )

            get_module_logger(__name__).info(
                f"Startup phase transition: {self._current_phase.name} -> {phase.name}"
            )
            self._phase_history.append(self._current_phase)
            self._current_phase = phase

    def get_phase(self) -> StartupPhase:
        with self._lock:
            return self._current_phase

    def is_env_ready(self) -> bool:
        with self._lock:
            return self._current_phase.value >= StartupPhase.ENV_LOADED.value

    def is_config_ready(self) -> bool:
        with self._lock:
            return self._current_phase.value >= StartupPhase.CONFIG_READY.value

    def is_running(self) -> bool:
        with self._lock:
            return self._current_phase == StartupPhase.RUNNING

    def assert_env_ready(self) -> None:
        if not self.is_env_ready():
            raise RuntimeError(
                f"Environment not ready! Current phase: {self.get_phase().name}. "
                f"Ensure environment is loaded before accessing get_config()."
            )

    def assert_config_ready(self) -> None:
        if not self.is_config_ready():
            raise RuntimeError(
                f"Config not ready! Current phase: {self.get_phase().name}. "
                f"Ensure config is initialized before use."
            )

    def _is_valid_transition(
        self, from_phase: StartupPhase, to_phase: StartupPhase
    ) -> bool:
        return to_phase.value == from_phase.value + 1


_startup_state_manager: StartupStateManager | None = None
_manager_lock = Lock()


def get_startup_state_manager() -> StartupStateManager:
    global _startup_state_manager

    if _startup_state_manager is None:
        with _manager_lock:
            if _startup_state_manager is None:
                _startup_state_manager = StartupStateManager()

    return _startup_state_manager


def set_phase(phase: StartupPhase) -> None:
    get_startup_state_manager().set_phase(phase)


def get_phase() -> StartupPhase:
    return get_startup_state_manager().get_phase()


def is_env_ready() -> bool:
    return get_startup_state_manager().is_env_ready()


def is_config_ready() -> bool:
    return get_startup_state_manager().is_config_ready()


def is_running() -> bool:
    return get_startup_state_manager().is_running()


def assert_env_ready() -> None:
    get_startup_state_manager().assert_env_ready()


def assert_config_ready() -> None:
    get_startup_state_manager().assert_config_ready()
