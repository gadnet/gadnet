title: Your browser says the connection is not private
severity: warning
summary: This router issues its own certificates. Install its certificate authority once and the warning stops - it is not a sign that something is wrong.

## Why the warning appears

Browsers trust a fixed list of public certificate authorities. This router runs
its own private authority instead, so that traffic between your device and the
router is encrypted without involving anyone outside your network.

Your browser has never seen that authority, so it does what it should when it
meets an unknown issuer: it warns you. Installing the router's certificate once
tells your device that this particular authority is expected here.

## Install the certificate

Use the download buttons at the bottom of this page:

- **Standard (CRT)** for Windows, Android and Linux.
- **Apple (iOS/macOS)** for iPhone, iPad and Mac - this is a configuration
  profile, and iOS additionally requires you to enable full trust afterwards
  (Settings, General, About, Certificate Trust Settings).

After installing, reload the page. The warning should be gone.

## Is it safe to install?

Installing a certificate authority is a real decision: it lets whoever holds
that authority's private key issue certificates your device will trust. Install
this one only if you administer this network or you trust whoever does. The key
never leaves the router.

If you are on a network you do not recognise, do not install it, and do not
proceed past the warning either.

## Verify you got the right file

Each download carries an `X-CA-Fingerprint` header holding the certificate's
SHA-256 fingerprint. An administrator can print the same fingerprint from the
router's admin panel; comparing the two confirms nothing was substituted in
transit. This matters most the first time, before any trust exists.

## Still warned after installing?

- Some browsers keep their own certificate store rather than the system one -
  Firefox is the common case, and it needs the certificate imported separately.
- Android distinguishes user-installed authorities from system ones; some apps
  ignore user-installed ones by design.
- If the warning names a *different* host than the one you typed, that is worth
  reporting to your administrator rather than clicking through.
