from __future__ import annotations

from typing import Any

from api.auth.webauthn.utils import CEREMONY_COOKIE_NAME


def approve(client: Any, response: Any, headers: dict[str, str] | None = None) -> Any:
    confirm = response.json()["confirm"]
    cookie = response.cookies.get(CEREMONY_COOKIE_NAME)
    assert cookie, "the sign-in answer must set the approval cookie"
    return client.post(
        "/browser/pair/approve",
        json={
            "approval": confirm["approval"],
            "profile_code": "83649172",
            **(
                {"new_profile_code": "83649172", "repeat_profile_code": "83649172"}
                if confirm.get("profile_code_setup")
                else {}
            ),
        },
        headers={**(headers or {}), "Cookie": f"{CEREMONY_COOKIE_NAME}={cookie}"},
    )


def code_after_approval(
    client: Any, response: Any, headers: dict[str, str] | None = None
) -> str:
    approved = approve(client, response, headers)
    assert approved.status_code == 200, approved.text
    return approved.json()["redirect"].split("?code=", 1)[1]
