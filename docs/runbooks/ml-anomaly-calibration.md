# ML Anomaly Detector — calibration runbook

> Operator-facing companion to `docs/security/detection-coverage.md`. Closes
> `audit-reports/ml-detection-audit.md` finding **MLD-MED-06**: the calibration
> procedure used to live only in code-level docstrings, so operators tuning a
> noisy or quiet detector had no documented path to follow. This runbook is
> that path.

The Tier-2 ML detector (`api/detection/tier2.py`) is **unsupervised**: it
learns from the events Tier-1 classifies as `normal` and scores the
`suspicious` ones against that baseline. There is no labelled ground truth on
a home router, so this runbook never refers to "precision" or "recall" —
those numbers are not derivable on this surface.

## 1. The unsupervised premise — what "calibration" means here

A supervised classifier is tuned against a held-out test set with known true
positives and false positives. We do not have one. What we DO have:

- A **stream of decision_function scores** from the IsolationForest. Inliers
  score above the threshold (`ML_ANOMALY_SCORE_THRESHOLD`, default `0.0`),
  outliers below.
- The **alert volume** the operator sees in the admin Anomaly panel.
- **Drift PSI** comparing the rolling baseline to last week's baseline.
- **Operator feedback** (`/feedback` endpoint, advisory only): the share of
  alerts the operator marks `false_positive`.

Calibration is the act of moving the threshold so the **alert volume hits the
budget the operator can triage** without burying real anomalies in noise. We
cannot say "the threshold is correct"; we can say "the threshold produces N
alerts/day, which is what the operator agreed to handle."

## 2. The proxy metrics — read these before changing anything

All four are exposed by `anomaly_detector.get_detection_stats` and surface in
the admin Anomaly stats panel (see `api/admin/dashboards/anomaly.py`):

| Proxy | Field | What it tells you |
|---|---|---|
| Alert volume | `tier2_anomalies` over a 24h window | Is the threshold producing more alerts than the operator can review? |
| Score distribution | `model_score_p50`, `model_score_p95` | Is the bulk of the distribution drifting toward the threshold (= baseline no longer fits)? |
| Drift PSI | `model_drift_psi`, `model_drift_detected` | Has the traffic mix shifted since the last retrain? |
| Feedback rate | `feedback_rate` | What fraction of reviewed alerts did the operator mark as false-positive? |

**Hard rule**: do not change the threshold until you have read the
distribution. Picking a number from intuition is the failure mode this
runbook exists to prevent.

## 3. Worked example — a 5-device household, ≤10 medium alerts/day

A 4-person household with a router + laptop + tablet + phone + smart TV. The
operator can realistically triage ≤10 medium-severity alerts a day before
"alert fatigue" sets in and they start dismissing without reading. Budget = 10.

Day-1 procedure (the first calibration after install):

1. **Wait 24h after the warmup gate clears.** The detector refuses to score
   until `ML_ANOMALY_MIN_TRAINING_SAMPLES` (default 200) real-normal samples
   are buffered. Until then, the admin panel reports `model_trained=false`
   and zero ML alerts. This is correct — do not "fix" it.
2. **Read the panel:** open `/admin/anomaly`. Note:
   - `tier2_anomalies` over the 24h window.
   - `model_score_p50`, `model_score_p95`.
3. **Compare to budget:**
   - `tier2_anomalies` ≤ 10 → leave the threshold alone.
   - `tier2_anomalies` between 10 and 30 → lower the threshold a notch
     (e.g. `0.0` → `-0.05`, see §4).
   - `tier2_anomalies` > 30 → either the threshold is wrong OR the traffic
     genuinely doesn't fit the IsolationForest. Check `model_drift_psi` first
     (if drifted: retrain via §5 and reassess, do not retune yet).
4. **For each alert** flagged by the operator as false-positive, hit
   `POST /admin/api/anomaly/alerts/{id}/feedback` with
   `{"classification": "false_positive"}`. This bumps `feedback_rate` but
   does NOT change the model — it is advisory telemetry.
5. **Repeat in 7 days.** Steady-state for a small household typically lands
   between 0 and 5 medium ML alerts/day after two retrain cycles.

If the operator can triage 50/day, raise the budget. If they can only triage
2, lower the threshold further. Budget is the input, threshold is the dial.

## 4. `contamination` vs `score_threshold` — what each one actually does

Both live in `MonitoringConfig` (sourced from `config/system.conf`).

| Knob | Effect on the model | Effect on alert volume |
|---|---|---|
| `ML_ANOMALY_CONTAMINATION` (default `0.02`) | Tells IsolationForest "expect about 2% of the training data to be outliers" — sets the internal decision offset. | Indirect: a higher contamination makes the model think outliers are more common, so the same score is more likely to be flagged. |
| `ML_ANOMALY_SCORE_THRESHOLD` (default `0.0`) | Direct cutoff applied AFTER scoring. `decision_function < threshold` = anomaly. | Direct: lowering it (e.g. to `-0.05`) flags FEWER events; raising it (e.g. to `0.05`) flags MORE. |

Rule of thumb:

- **Tune `score_threshold` for alert volume.** It is operationally cheap to
  change and the effect is immediate (next score call).
- **Touch `contamination` only when the baseline itself is suspect.** It
  takes effect on the next retrain (every `ML_ANOMALY_RETRAIN_INTERVAL_MINUTES`,
  default 30 min) — so the feedback loop is much slower. Reach for it when
  the operator believes the learned-normal buffer contains attack traffic
  (i.e. Tier-1 missed the attack and the detector learned the attack as
  normal). The pre-serve drift gate (`ML_ANOMALY_PRE_SERVE_DRIFT_MULTIPLE`,
  default `2.0`) protects against this by refusing to promote a baseline
  whose PSI has moved by more than 2× the drift threshold.

## 5. When to retrain on demand

The scheduler retrains every `ML_ANOMALY_RETRAIN_INTERVAL_MINUTES` (default
30) and persists the baseline through reboot. There are three operational
situations where on-demand retraining is the right answer:

1. **You just lowered `ML_ANOMALY_CONTAMINATION`** — retrain so the new
   contamination is reflected immediately. Without a retrain, the change
   sits in config until the next scheduled cycle.
2. **You added or removed devices** — the traffic mix shifted; let the model
   re-baseline.
3. **`model_drift_detected` is True for >24h without auto-clearing** — the
   scheduler should have caught this, but if it didn't (e.g. the scheduler
   was off, or the pre-serve gate rejected three retrains in a row), a
   manual retrain prompts the gate's drift evaluation again.

**How**: from the admin Anomaly panel, click **Retrain baseline**, or
direct-call:

```http
POST /admin/api/anomaly/training/baseline
```

The response (MLD-MED-02 closure) carries the real outcome:

```json
{
  "success": true,
  "retrained": true,
  "persisted": true,
  "samples_seen": 1247,
  "model_last_update": "2026-05-29T13:42:11+00:00",
  "drift_psi": 0.08,
  "drift_detected": false
}
```

If `"retrained": false` comes back, the pre-serve gate refused — read
`drift_psi`. If it exceeds `2 × ML_ANOMALY_DRIFT_PSI_THRESHOLD` (default
0.4), the baseline candidate is too far from the current accepted baseline
to be safe. Wait a cycle or investigate the traffic source.

## 6. IPS auto-enforcement — unwedge path

The IPS gate (`api/detection/enforcement_gate.py`) can auto-isolate a device
on a critical or opt-in alert. Default is `dry_run` so this is observable
without being consequential. Two safeguards protect the operator:

- **`IPS_REQUIRE_TIER_AGREEMENT`** (default `true`, IPS-MED-02): a
  non-critical Tier-2 ML alert must have `tier1_confirmation=true` in its
  metadata (i.e. a Tier-1 critical fired for the same source+event in the
  same cycle) before the per-type opt-in promotes to AUTO. Stops the soft
  signal from driving consequential block actions alone.
- **Admin-MAC protection** (IPS-MED-03): `enforce_alert` checks
  `_is_admin_device(mac)` against the `admin` zone membership; an alert
  against the operator's own device is downgraded to dry-run and audit-logged
  as `threat_enforcement_admin_skipped`. The router never auto-locks-out the
  operator who is trying to defend it.

**If an auto-block fires and you are locked out**:

1. The DROP rule has a TTL — default `IPS_AUTO_EXPIRE_HOURS=1`. Wait 1h
   (or whatever your knob is, up to the 168h hard ceiling). The rule
   self-expires.
2. **Recovery via setup AP**: the Setup AP (`wlan0` SSID) is a separate
   bridge and is not affected by `isolation`-zone DROP rules on `br-lan`.
   Connect to Setup AP, log in to `https://setup.gadnet.local:8443`, and
   from the admin Anomaly panel resolve the alert and flip
   `IPS_ENFORCEMENT_MODE` back to `dry_run` while you investigate.
3. **Out-of-band edit** of `/etc/gadnet/config/system.conf` if you have
   serial console access: set `IPS_ENFORCEMENT_MODE="dry_run"` and restart
   the `gadnet` service.
4. **After recovery**: review the audit log entry
   (`event_type="threat_enforcement_applied"`) for the alert that triggered
   the block. If it was a false positive, tighten `IPS_AUTO_TYPES` or set
   `IPS_REQUIRE_TIER_AGREEMENT=true`.

## References

- `docs/security/detection-coverage.md` — what each detector catches.
- `audit-reports/ml-detection-audit.md` — the audit this runbook closes.
- `config/system.conf:1199-1240` — the live `ML_ANOMALY_*` / `IPS_*` block.
- `api/detection/tier2.py` — the IsolationForest detector and its docstring.
- `.claude/skills/ml-detection-audit/references/anomaly-detection-theory.md` —
  data vs concept drift, threshold calibration theory.
- `.claude/skills/ml-detection-audit/references/isolation-forest.md` — the
  algorithm and score interpretation.
