# Runbook — household member on a real phone (PoC-3′ + PoC-8)

**Last reviewed:** 2026-09-26
**Audience:** the admin, with one Android or iPhone that is not the admin's.
**Proves:** (1) a passkey for RP ID `gadnet` can be created on a phone
through Related Origin Requests (PoC-3′, `docs/design/gadnet-browser-plan.md`
§8), and (2) a member's DNS policy follows their sign-in onto that phone and
leaves with it (PoC-8). Everything here is exercised in unit tests; only a
device answers whether the phone's browser accepts the ceremony.

Takes about 10 minutes. Record the outcome in §8 of the browser plan.

## 0. Before you start

1. Router on a build containing `main` ≥ `7b432d8` (roles, enrolment,
   member pages).
2. Phone browser: **Safari 18+** (iOS 18+) or **Chrome 128+** (Android).
   Firefox does not implement Related Origin Requests — it will fail by
   design; note it, do not debug it.
3. The phone must trust the GADNET Root CA (same profile as admin
   onboarding), otherwise `https://admin.gadnet` fails before any passkey.

## 1. Create the member (admin browser)

1. Admin panel → **Roles**: open **Child** → *Edit* → tick **Members without
   a session policy of their own use this template**, mode *Per user*,
   zones `guest`, save. *Why:* the captive-portal sign-in refuses a user
   with no session policy ("No policy found"); the built-in templates ship
   without one on purpose, so the admin chooses the zone.
2. **Users** → *Add User*: username `kidtest`, access level **User**, role
   **Child**. A **Passkey setup link** dialog with a QR opens.

Pass: the dialog shows a QR and "Valid until …" ~15 min ahead.

## 2. Enrol the passkey (PoC-3′) — on the phone

1. Scan the QR. The page "Set up your passkey — Welcome, kidtest" opens.
2. Tap **Create passkey**, confirm with fingerprint / face / screen lock.

| Result | Meaning |
|---|---|
| "Your passkey is ready" | **PoC-3′ PASS**: ROR works for `gadnet` on this browser. |
| `SecurityError` / "not allowed for this RP ID" | ROR not honoured → decision D-3 (two-label hostname) is needed. Check `curl -sk https://admin.gadnet/.well-known/webauthn` returns the origins list first. |
| `NotAllowedError` right after the biometric prompt | Same symptom as DF26-06 — test the phone on https://webauthn.io to split "phone/account" from "router". |
| "This link no longer works" | Link expired or re-issued — admin → user menu → **Passkey setup link**. |

Router evidence: `grep member_passkey_enrolled /var/log/gadnet/audit.log`
(the token itself never appears: `grep enrol /var/log/gadnet/access.log`
shows `/auth/enrol/abcdef...`).

## 3. Policy follows the sign-in (PoC-8)

1. Connect the phone to the LAN Wi-Fi so it gets a lease; note its IP
   (admin → Devices), call it `$IP`.
2. On the router, the baseline — no member tag on that address yet:

   ```sh
   grep -F "$IP" /etc/unbound/conf.d/rpz-tags.conf || echo "no entry (ok)"
   ```

3. On the phone, sign in through the captive portal with the passkey
   (user-context passkey sign-in).
4. Within ~5 s (re-apply is spawned on session start; the 60 s schedule tick
   is the fallback):

   ```sh
   grep -F "$IP" /etc/unbound/conf.d/rpz-tags.conf
   ```

   Pass: the line carries the Child role's policy tag (and
   `gadnet-safesearch` if the role has SafeSearch).
5. From the phone, open a site in a category the Child policy blocks
   (e.g. a game site): blocked. `https://www.google.com/search?q=test`
   redirects to SafeSearch if enabled.
6. End the network sign-in: on the phone open `https://admin.gadnet/member/`
   → **End** next to this device. (**Sign out** there ends the web session
   only, not the network sign-in.) Within ~5 s the tags leave `$IP` (step 2
   command prints "no entry" again, or only the owner's/zone tags).

## 4. Withdrawal

1. Sign the phone in again (step 3.3), then in the admin panel **Disable**
   the user.
2. Pass: the portal session ends immediately
   (`grep "Account disabled" /var/log/gadnet/app.log` or the session list),
   and the tags leave `$IP` as in 3.6.

## 5. Admin host refuses the member

On the phone, open `https://admin.gadnet/admin/` while signed in as
`kidtest`. Pass: you land on **My account** (`/member/`), never on an admin
page. `curl` equivalent from the admin PC with the member's cookie answers
`303 Location: /member/` for pages and `403 admin_role_required` for
`/admin/api/*`.

## Recording the result

Add one line per browser tested to `docs/design/gadnet-browser-plan.md` §8
(PoC-3′ and PoC-8 rows): date, phone model, OS + browser version,
PASS/FAIL, and for a FAIL the exact error text.
