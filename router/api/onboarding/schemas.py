from typing import NotRequired

from typing_extensions import TypedDict


class OnboardingSetup(TypedDict):
    host: str
    api_port: int
    ca_sha256: str | None
    onboarding_host: str


class BrowserInstaller(TypedDict):
    version: str | None
    filename: str
    size: int | None
    sha256: str | None
    signer_fingerprint: str | None
    released: str | None
    url: str
    signature_url: NotRequired[str]


class BrowserInstallerIndex(TypedDict):
    apps: dict[str, BrowserInstaller]
    setup: OnboardingSetup
    setup_uri: str
