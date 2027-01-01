from __future__ import annotations

from pydantic import BaseModel, Field


class SuccessEnvelope(BaseModel):

    success: bool = Field(True, description="True on a successful response.")


_SuccessEnvelope = SuccessEnvelope


__all__ = ["SuccessEnvelope", "_SuccessEnvelope"]
