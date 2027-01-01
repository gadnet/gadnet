title: A system update is available
severity: info
summary: Your router found a newer release of its own software. Nothing has been installed yet unless automatic updates are on.

## What this notification means

The router periodically checks a signed release manifest for newer versions of
itself. This notification says a newer release exists and names it. It is not a
warning, and nothing on your network is currently broken.

## Do I need to do anything?

- If the notification mentions a **security** release, apply it soon. These
  contain fixes for problems that are already public.
- Otherwise it can wait for a convenient moment. Updates apply during the
  maintenance window your administrator configured, and the router restarts
  briefly when one is installed.

Only an administrator can start or postpone an update, from the admin panel.

## Will the network go down?

An update restarts the router's services and, for some releases, the whole
device. Expect a short interruption - roughly the length of a normal reboot.
Devices reconnect on their own afterwards; you do not need to re-pair anything.

## What if an update goes wrong?

The router keeps the previous version on disk and can roll back to it. If a boot
fails after an update, it restores the last known-good system by itself. Your
settings, certificates and device assignments survive that rollback.
