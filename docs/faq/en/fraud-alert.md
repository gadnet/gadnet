title: You may be being manipulated
severity: critical
summary: Your router saw a pattern that matches a common phone scam. If someone is on the line with you right now, stop and read this before you do anything else.

## What just happened

A device on your network opened a site that your network administrator marked as
sensitive - usually a bank, a payment provider or a government service. Depending
on how the rule was set up, the router may also have seen a **voice call or chat
session running at the same time**, on WhatsApp, Messenger, Telegram or a similar
app.

That combination is the reason you got a notification. On its own, visiting your
bank is completely normal. Doing it while a stranger talks you through it is the
single most common shape of the "bank employee" scam.

## Why this pattern matters

A scam call usually goes like this:

1. Someone calls, often from a number that looks official, and says your money is
   at risk - a fraudulent transfer, a compromised account, a "security check".
2. They create urgency. You are told to act now, and not to hang up.
3. They ask you to open your banking site or app **while still on the call**.
4. They walk you through installing remote-access software, or ask for codes from
   SMS or your authenticator app, or dictate a transfer "to a safe account".

Steps 3 and 4 are what this alert is about. A real bank will never ask for them.

## What to do right now

- **Hang up.** If the call is genuine, you lose nothing by calling back.
- **Do not install anything** they ask you to install. Remote-desktop tools such
  as AnyDesk, TeamViewer, RDP or VNC give the caller full control of your device.
- **Do not read out codes.** No bank, no police force and no government office
  will ever ask for an SMS code, an authenticator code or a full password.
- **Do not move money to a "safe account".** That account belongs to the caller.
- **Call your bank back on the number printed on your card** or on the official
  website you typed in yourself - never a number the caller gave you.

If you had already started a transfer, call your bank immediately and say you may
be the victim of an ongoing scam. Speed matters more than certainty here.

## What the router did

Alongside this notification, the rule may have temporarily blocked the messaging
apps involved and the ports used by remote-desktop tools, for a short window set
by your administrator. That is deliberate: it takes away the two things a caller
needs most while they still have you on the line. Normal browsing is unaffected,
and the block lifts by itself.

## What the router did not do

It did not listen to your call, read your messages, or see anything you typed. It
matched two things only: a domain name being looked up, and the shape of the
network traffic around it. It has no idea who called you or what was said.

## If this was a false alarm

This can fire legitimately - you might simply have been on a call with a family
member while checking your balance. Nothing has been reported to anyone, and no
action is required. If it happens often enough to be annoying, ask your network
administrator to narrow the rule.
