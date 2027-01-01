import asyncio

from api.core.config import _get_system_value

from .engine import VoiceEngine

engine = VoiceEngine()
command_lock = asyncio.Lock()
speech_lock = asyncio.Lock()


def is_enabled() -> bool:
    return bool(_get_system_value("VOICE_ASSISTANT_ENABLED", False, bool))


def keep_in_memory() -> bool:
    return bool(_get_system_value("VOICE_ASSISTANT_KEEP_IN_MEMORY", True, bool))


def voice_feedback_enabled() -> bool:
    return bool(_get_system_value("VOICE_ASSISTANT_VOICE_FEEDBACK", False, bool))
