# Official fleet anchors

Public fleet anchors (`anchor.json` from `scripts/tools/fleet_authority.py init`)
placed here ship in the image at `/etc/gadnet/federation-anchors/`. Routers show
passports from these fleets as **official GADNET**.

Only public anchors belong here. The fleet key (`fleet-key.pem`) stays on the
offline machine of the fleet owner and must never be committed.

The directory is empty until the official GADNET fleet key is generated offline.
