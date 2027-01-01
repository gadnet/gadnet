from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .remote_config import normalise_relay_url


class PartnerProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=120)
    relay_url: str = Field(max_length=512)
    access_policy: Literal["device_passkey", "certificate_fido2"]

    @field_validator("relay_url")
    @classmethod
    def validate_relay_url(cls, value: str) -> str:
        url = normalise_relay_url(value)
        if url is None:
            raise ValueError("Use a secure relay URL without credentials or a query.")
        return url
