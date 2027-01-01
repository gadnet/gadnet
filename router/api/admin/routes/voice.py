#!/usr/bin/env python3

from __future__ import annotations

import http.client
import time
from base64 import b64encode
from typing import Annotated, Any, Literal
from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from api.admin.models.responses import (
    AssistantActionResponse,
    AssistantCancelledResponse,
    VoiceTranscriptionResponse,
)
from api.infrastructure.errors.responses import media_response

from ...auth import User, get_current_user_from_request
from ...auth.dependencies import require_admin, verify_csrf_token_state_changing
from ...auth.fresh_proof import STEP_UP_WINDOW_SECONDS, has_fresh_proof
from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from ..voice.assistant_models import DeviceView, HelpExample
from ..voice.dispatcher import VoiceDispatcher
from ..voice.engine import MAX_PROMPT_LENGTH
from ..voice.grammar import ParsedVoiceCommand
from ..voice.history import HistoryGeneration, voice_history
from ..voice.service import command_lock as _voice_job
from ..voice.service import engine as _engine
from ..voice.service import speech_lock as _speech_job
from ..voice.service import voice_feedback_enabled
from ..voice.session_scope import scoped_conversation_id
from ..voice.tts import MAX_TTS_LENGTH, piper_tts

voice_router = APIRouter(
    prefix="/voice",
    tags=["Voice Assistant"],
    dependencies=[Depends(require_admin), Depends(verify_csrf_token_state_changing)],
)

_dispatcher = VoiceDispatcher()
logger = get_module_logger(__name__)

Language = Literal["pl", "en"]
VoiceId = Literal["darkman", "gosia", "mc_speech", "lessac"]


class VoiceStatusResponse(BaseModel):
    enabled: bool
    keep_in_memory: bool
    voice_feedback: bool
    step_up_timeout: int
    model_ready: bool
    tts_engine: str = "piper"
    tts_ready: bool = False
    tts_languages: list[Language] = Field(default_factory=list)
    stt_ready: bool = False
    stt_engine: str = "whisper.cpp"
    maintenance: dict[str, Any] = Field(default_factory=dict)


class VoiceOptions(BaseModel):
    language: Language = "pl"
    voice_id: VoiceId | None = None


class VoiceExecuteRequest(VoiceOptions):
    prompt: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True, min_length=1, max_length=MAX_PROMPT_LENGTH
        ),
    ]


class VoiceTTSRequest(VoiceOptions):
    text: Annotated[
        str,
        StringConstraints(
            strip_whitespace=True, min_length=1, max_length=MAX_TTS_LENGTH
        ),
    ]


class VoiceTTSAudio(BaseModel):
    audio_base64: str


class VoiceExecuteResponse(BaseModel):
    success: bool
    action: str | None = None
    message: str
    speech_text: str | None = None
    voice_feedback: bool = False
    audio_base64: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


def _read_flag(key: str) -> bool:
    return bool(_get_system_value(key, False, bool))


def _is_voice_enabled() -> bool:
    return _read_flag("VOICE_ASSISTANT_ENABLED")


def _is_keep_in_memory() -> bool:
    return bool(_get_system_value("VOICE_ASSISTANT_KEEP_IN_MEMORY", True, bool))


def _is_voice_feedback_enabled() -> bool:
    return voice_feedback_enabled()


def _get_step_up_timeout() -> int:
    timeout = _get_system_value(
        "VOICE_ASSISTANT_STEP_UP_TIMEOUT", STEP_UP_WINDOW_SECONDS, int
    )
    return max(30, min(timeout, STEP_UP_WINDOW_SECONDS))


async def _authorize_voice(request: Request, user: User, language: Language) -> None:
    if not _is_voice_enabled():
        raise HTTPException(
            400,
            (
                "Asystent głosowy jest wyłączony."
                if language == "pl"
                else "The voice assistant is disabled."
            ),
        )
    if not await has_fresh_proof(
        request,
        user.username,
        window_seconds=_get_step_up_timeout(),
        purpose="admin",
        allow_tls=False,
    ):
        raise HTTPException(
            403,
            {
                "message": (
                    "Zaloguj się ponownie kluczem dostępu (np. Windows Hello)."
                    if language == "pl"
                    else "Sign in again using a passkey (for example, Windows Hello)."
                ),
                "error_code": "VOICE_STEP_UP_REQUIRED",
            },
        )


class VoicePresenceRequest(BaseModel):
    panel_id: UUID


@voice_router.post("/presence", response_model=dict[str, int])
async def voice_presence(
    request: Request, payload: VoicePresenceRequest
) -> dict[str, int]:
    from ..voice.maintenance import request_warmup
    from ..voice.presence import active_count, touch

    touch(request, str(payload.panel_id))
    request_warmup()
    return {"active_panels": active_count()}


@voice_router.get("/status", response_model=VoiceStatusResponse)
async def get_voice_status() -> VoiceStatusResponse:
    from ..voice import maintenance
    from ..voice.stt import whisper_stt

    languages = piper_tts.ready_languages()
    return VoiceStatusResponse(
        enabled=_is_voice_enabled(),
        keep_in_memory=_is_keep_in_memory(),
        voice_feedback=_is_voice_feedback_enabled(),
        step_up_timeout=_get_step_up_timeout(),
        model_ready=_engine.is_available(),
        tts_ready=bool(languages),
        tts_languages=languages,
        stt_ready=whisper_stt.is_ready(),
        maintenance=maintenance.status(),
    )


@voice_router.post(
    "/tts",
    response_class=Response,
    responses={
        200: {
            "model": VoiceTTSAudio,
            **media_response("Synthesized speech.", binary=("audio/wav",)),
        }
    },
)
async def generate_voice_tts(
    request: Request,
    payload: VoiceTTSRequest,
    current_user: User = Depends(get_current_user_from_request),
) -> Response:
    await _authorize_voice(request, current_user, payload.language)
    if not _is_voice_feedback_enabled():
        raise HTTPException(403, "Voice feedback is disabled.")
    if _voice_job.locked():
        raise HTTPException(
            429,
            {
                "error_code": "VOICE_TTS_BUSY",
                "message": (
                    "Synteza mowy jest zajęta."
                    if payload.language == "pl"
                    else "Speech synthesis is busy."
                ),
            },
        )
    async with _voice_job:
        wav = await anyio.to_thread.run_sync(
            lambda: piper_tts.synthesize_wav(
                payload.text, payload.voice_id, language=payload.language
            )
        )
    if not wav:
        raise HTTPException(
            503, "Speech synthesis is unavailable for the selected voice."
        )
    headers = {"Cache-Control": "no-store", "Vary": "Accept"}
    if request.headers.get("accept") == "application/json":
        return JSONResponse(
            content={"audio_base64": b64encode(wav).decode("ascii")}, headers=headers
        )
    return Response(content=wav, media_type="audio/wav", headers=headers)


@voice_router.post("/execute", response_model=VoiceExecuteResponse)
async def execute_voice_command(
    request: Request,
    payload: VoiceExecuteRequest,
    current_user: User = Depends(get_current_user_from_request),
) -> VoiceExecuteResponse:
    history_generation = voice_history.generation(current_user.username)
    await _authorize_voice(request, current_user, payload.language)
    if _voice_job.locked():
        raise HTTPException(429, "Voice assistant is busy.")

    def parse() -> ParsedVoiceCommand | None:
        try:
            return _engine.parse_command(payload.prompt)
        finally:
            if not _is_keep_in_memory():
                _engine.unload_model()

    async with _voice_job:
        parsed = await anyio.to_thread.run_sync(parse)
        feedback = _is_voice_feedback_enabled()
        if parsed is None:
            message = (
                "Nie rozpoznano polecenia. Powiedz: Sprawdź stan internetu."
                if payload.language == "pl"
                else "Command not recognized. Say: Check internet status."
            )
            response = VoiceExecuteResponse(
                success=False,
                message=message,
                speech_text=message,
                voice_feedback=feedback,
            )
        else:
            result = await _dispatcher.dispatch(
                parsed, current_user.username, language=payload.language
            )
            response = VoiceExecuteResponse(
                success=result.success,
                action=result.action,
                message=result.message,
                speech_text=result.speech_text,
                voice_feedback=feedback,
                details=result.details,
            )
        if feedback and response.speech_text:
            speech_text = response.speech_text
            response.audio_base64 = await anyio.to_thread.run_sync(
                lambda: piper_tts.synthesize_base64(
                    speech_text, payload.voice_id, language=payload.language
                )
            )
        await _dispatcher._safe_log_audit(
            "command",
            current_user.username,
            {
                "action": response.action or "unrecognized",
                "success": response.success,
                "language": payload.language,
            },
        )
        await voice_history.record(
            current_user.username,
            {
                "prompt": _engine.sanitize_prompt(payload.prompt),
                "action": response.action,
                "success": response.success,
                "speech_text": response.speech_text,
            },
            generation=history_generation,
        )
        return response


@voice_router.post("/parse")
async def parse_and_execute_dashboard_voice(
    request: Request,
    payload: VoiceExecuteRequest,
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    result = await execute_voice_command(request, payload, current_user)
    return {
        "success": result.success,
        "action": result.action,
        "response_message": result.message,
        "tts_speech_text": result.speech_text,
        "audio_base64": result.audio_base64,
        "history": (await get_voice_history(current_user))["history"],
        "details": result.details,
    }


@voice_router.get("/history")
async def get_voice_history(
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    return {"history": await voice_history.list(current_user.username)}


class AssistantHelpResponse(BaseModel):
    operations: list[str]
    context: dict[str, list[str]]
    context_unavailable: list[str]
    read_examples: dict[str, tuple[str, str]]
    device_read_examples: dict[DeviceView, tuple[str, str]]
    knowledge_examples: list[HelpExample]
    navigation_examples: list[HelpExample]


@voice_router.get("/assistant/help", response_model=AssistantHelpResponse)
async def get_assistant_help(response: Response) -> AssistantHelpResponse:
    from ..voice.assistant_context import load_help_inventory
    from ..voice.assistant_models import OPERATIONS
    from ..voice.help_catalog import READ_EXAMPLES, device_read_examples
    from ..voice.knowledge import help_examples
    from ..voice.panel_guide import navigation_examples

    response.headers["Cache-Control"] = "no-store"
    inventory, unavailable = await load_help_inventory()
    context: dict[str, list[str]] = {}
    for kind in ("devices", "users", "zones", "policies", "profiles"):
        rows = getattr(inventory, kind)
        if kind == "users":
            rows = [
                row
                for row in rows
                if row["id"] != "admin" and "admin" not in row.get("roles", [])
            ]
        context[kind] = [str(row.get("name") or row["id"]) for row in rows[:5]]
    return AssistantHelpResponse(
        operations=list(OPERATIONS),
        context=context,
        context_unavailable=unavailable,
        read_examples=READ_EXAMPLES,
        device_read_examples=device_read_examples(inventory),
        knowledge_examples=help_examples(),
        navigation_examples=navigation_examples(),
    )


@voice_router.post("/history/clear")
async def clear_voice_history(
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    await _authorize_voice(request, current_user, "en")
    if not await voice_history.clear(current_user.username):
        raise HTTPException(
            503, {"message": "History deletion could not be confirmed. Retry later."}
        )
    from ..voice import assistant_session

    for key in list(assistant_session._conversations):
        if key[0] == current_user.username:
            del assistant_session._conversations[key]
    for key, pending in list(assistant_session._pending.items()):
        if pending.owner[0] == current_user.username and not pending.running:
            del assistant_session._pending[key]
    await _dispatcher._safe_log_audit("history_cleared", current_user.username, {})
    return {"success": True, "history": []}


class AssistantRequest(VoiceExecuteRequest):
    model_config = ConfigDict(extra="forbid")
    conversation_id: UUID


class AssistantConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    conversation_id: UUID
    confirmation_token: str = Field(
        min_length=24, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"
    )


class SpeechRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    audio_base64: str = Field(min_length=4, max_length=1_280_000)


@voice_router.post("/stream-ticket")
async def create_speech_ticket(
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
) -> dict[str, Any]:
    from ..voice.streaming import issue_ticket
    from ..voice.stt import whisper_stt

    if not _is_voice_enabled() or not whisper_stt.is_ready():
        raise HTTPException(503, {"message": "Local speech recognition is unavailable"})
    if _speech_job.locked():
        raise HTTPException(429, {"message": "Speech recognition is busy"})
    return issue_ticket(request, current_user.username)


async def _assistant_reply(
    result,
    prompt,
    user,
    history_id=None,
    *,
    language: str,
    synthesize=True,
    history_generation: HistoryGeneration | None = None,
):
    message = result.get("message", "")
    feedback = _is_voice_feedback_enabled()
    speech_text = result.get("speech_text", message)[:MAX_TTS_LENGTH]
    can_speak = (
        feedback and bool(speech_text) and not result.get("requires_confirmation")
    )
    result.update(
        voice_feedback=feedback,
        speech_text=speech_text,
    )
    if can_speak and not synthesize and result.get("success"):
        result["speech_pending"] = True
        result["speech_language"] = language
    if can_speak and synthesize:
        try:
            result["audio_base64"] = await anyio.to_thread.run_sync(
                lambda: piper_tts.synthesize_base64(speech_text, language=language)
            )
        except Exception as exc:
            logger.warning("Assistant speech failed: error_type=%s", type(exc).__name__)
    if prompt:
        entry = {
            "prompt": _engine.sanitize_prompt(prompt),
            "action": "assistant",
            "success": result.get("success", False),
            "speech_text": message,
        }
        await voice_history.record(
            user.username, entry, history_id, generation=history_generation
        )
    return result


@voice_router.post(
    "/assistant/plan",
    responses={200: {"model": AssistantActionResponse}},
)
async def plan_assistant_action(
    payload: AssistantRequest,
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
):
    from ...i18n import get_configured_language
    from ..voice import assistant_session

    if not _is_voice_enabled():
        raise HTTPException(400, {"message": "Assistant is disabled"})
    history_generation = voice_history.generation(current_user.username)
    from ..voice.assistant_models import (
        READ_OPERATIONS,
        STATUS_OPERATIONS,
        RoutineCommand,
        RoutinePlan,
    )
    from ..voice.maintenance import foreground_started
    from ..voice.presence import touch, wait_for_release

    conversation_id = await scoped_conversation_id(
        request, current_user, payload.conversation_id
    )
    touch(request, "command")
    language = get_configured_language()
    critical = assistant_session.is_critical_request(payload.prompt)
    if critical:
        direct = assistant_session.protected_compound_plan(
            payload.prompt, current_user.username
        )
    else:
        if information := assistant_session.informational_reply(
            payload.prompt, current_user.username, conversation_id, language
        ):
            return await _assistant_reply(
                information,
                payload.prompt,
                current_user,
                language=language,
                synthesize=False,
                history_generation=history_generation,
            )
        direct = assistant_session.direct_request(
            payload.prompt, current_user.username, conversation_id
        )
    if isinstance(direct, RoutineCommand) and direct.operation in STATUS_OPERATIONS:
        result = await assistant_session.plan_status(
            payload.prompt,
            conversation_id,
            current_user,
            language,
            operation=direct.operation,
            request=request,
            target=direct.target,
            traffic_hours=direct.traffic_hours,
            traffic_class=direct.traffic_class,
            **(
                {"calendar_period": direct.name}
                if direct.operation == "get_ai_usage"
                else {}
            ),
        )
        return await _assistant_reply(
            result,
            payload.prompt,
            current_user,
            language=language,
            synthesize=False,
            history_generation=history_generation,
        )
    if (
        isinstance(direct, RoutineCommand)
        and (direct.operation in READ_OPERATIONS or direct.needs_connection_service)
    ) or (
        isinstance(direct, RoutinePlan)
        and (
            direct.question
            or all(step.operation in READ_OPERATIONS for step in direct.steps)
        )
    ):
        result = await assistant_session.plan(
            _engine,
            payload.prompt,
            conversation_id,
            request,
            current_user,
            language,
            direct=direct,
        )
        return await _assistant_reply(
            result,
            payload.prompt,
            current_user,
            language=language,
            synthesize=False,
            history_generation=history_generation,
        )
    if direct is None:
        if combined := await assistant_session.compound_information_reply(
            payload.prompt,
            conversation_id,
            request,
            current_user,
            language,
            allow_clarification=not critical,
        ):
            return await _assistant_reply(
                combined,
                payload.prompt,
                current_user,
                language=language,
                synthesize=False,
                history_generation=history_generation,
            )
        if critical:
            refusal = await assistant_session.plan(
                _engine,
                payload.prompt,
                conversation_id,
                request,
                current_user,
                language,
            )
            return await _assistant_reply(
                refusal, "", current_user, language=language, synthesize=False
            )
        await foreground_started()
        await wait_for_release()
    if _voice_job.locked():
        raise HTTPException(429, {"message": "Assistant is busy"})
    async with _voice_job:
        started = time.monotonic()
        logger.info("Assistant planning started")
        history_id = await voice_history.record(
            current_user.username,
            {
                "prompt": _engine.sanitize_prompt(payload.prompt),
                "speech_text": "Processing…",
                "success": None,
            },
            generation=history_generation,
        )
        if not voice_history.is_current(current_user.username, history_generation):
            raise HTTPException(
                409,
                {
                    "message": "The conversation context was cleared. Repeat the request."
                },
            )
        try:
            result = await assistant_session.plan(
                _engine,
                payload.prompt,
                conversation_id,
                request,
                current_user,
                language,
                **({"direct": direct} if direct is not None else {}),
            )
        except (ValidationError, ValueError) as exc:
            logger.warning(
                "Assistant response rejected: error_type=%s", type(exc).__name__
            )
            result = {
                "success": False,
                "message": "Nie udało się bezpiecznie rozpoznać polecenia. / The request could not be safely interpreted.",
                "needs_clarification": True,
            }
        except TimeoutError as exc:
            logger.warning("Assistant planning timed out")
            await voice_history.record(
                current_user.username,
                {"success": False, "speech_text": "The assistant timed out."},
                history_id,
                generation=history_generation,
            )
            raise HTTPException(
                504,
                {"message": "Checking data timed out. Please try again shortly."},
            ) from exc
        except (OSError, RuntimeError, http.client.HTTPException) as exc:
            logger.warning("Assistant unavailable: error_type=%s", type(exc).__name__)
            await voice_history.record(
                current_user.username,
                {"success": False, "speech_text": "The assistant is unavailable."},
                history_id,
                generation=history_generation,
            )
            raise HTTPException(
                503, {"message": "Local assistant model is unavailable. Retry later."}
            ) from exc
        except HTTPException:
            await voice_history.record(
                current_user.username,
                {"success": False, "speech_text": "The request was rejected."},
                history_id,
                generation=history_generation,
            )
            raise
        finally:
            if direct is None and not _is_keep_in_memory():
                await anyio.to_thread.run_sync(_engine.unload_model)
            logger.info(
                "Assistant planning finished: elapsed_seconds=%.3f",
                time.monotonic() - started,
            )
        pending = assistant_session._pending.get(result.get("confirmation_token"))
        if pending is not None:
            pending.history_id = history_id
        return await _assistant_reply(
            result,
            payload.prompt,
            current_user,
            history_id,
            language=language,
            history_generation=history_generation,
        )


@voice_router.post(
    "/assistant/confirm",
    responses={200: {"model": AssistantActionResponse}},
)
async def confirm_assistant_action(
    payload: AssistantConfirmation,
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
):
    from ...i18n import get_configured_language
    from ..voice import assistant_session

    history_generation = voice_history.generation(current_user.username)
    language = get_configured_language()
    await _authorize_voice(request, current_user, language)
    conversation_id = await scoped_conversation_id(
        request, current_user, payload.conversation_id
    )
    if _voice_job.locked():
        raise HTTPException(429, {"message": "Assistant is busy"})
    async with _voice_job:
        result = await assistant_session.confirm(
            payload.confirmation_token,
            conversation_id,
            request,
            current_user,
            language,
        )
        pending = assistant_session._pending.get(payload.confirmation_token)
        return await _assistant_reply(
            result,
            pending.prompt if pending else "",
            current_user,
            pending.history_id if pending else None,
            language=language,
            history_generation=history_generation,
        )


@voice_router.post(
    "/assistant/cancel",
    responses={200: {"model": AssistantCancelledResponse}},
)
async def cancel_assistant_action(
    payload: AssistantConfirmation,
    request: Request,
    current_user: User = Depends(get_current_user_from_request),
):
    from ..voice import assistant_session

    conversation_id = await scoped_conversation_id(
        request, current_user, payload.conversation_id
    )
    return await assistant_session.cancel(
        payload.confirmation_token, conversation_id, current_user
    )


@voice_router.post(
    "/transcribe",
    responses={200: {"model": VoiceTranscriptionResponse}},
)
async def transcribe_speech(
    payload: SpeechRequest, current_user: User = Depends(get_current_user_from_request)
):
    from ...i18n import get_configured_language
    from ..voice.stt import whisper_stt

    if not _is_voice_enabled():
        raise HTTPException(400, {"message": "Assistant is disabled"})
    if not whisper_stt.is_ready():
        raise HTTPException(503, {"message": "Local speech recognition is unavailable"})
    if _speech_job.locked():
        raise HTTPException(429, {"message": "Speech recognition is busy"})
    async with _speech_job:
        try:
            text = await anyio.to_thread.run_sync(
                lambda: whisper_stt.transcribe(
                    payload.audio_base64, get_configured_language()
                )
            )
        except ValueError as exc:
            raise HTTPException(422, {"message": "Invalid audio input"}) from exc
        except Exception as exc:
            raise HTTPException(
                503, {"message": "Local speech recognition failed; retry."}
            ) from exc
    return {"text": text, "language": get_configured_language()}
