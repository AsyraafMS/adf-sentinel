"""Tests for policy engine: dedupe, update, reminder, caps, kill switch, snapshots."""

from __future__ import annotations

import os
import tempfile
import unittest

from adf_sentinel.config import default_config
from adf_sentinel.model import Finding
from adf_sentinel.policy import Policy


def _finding(key: str = "recon|app|1.2.3.4", sev: str = "medium", ts: float = 1000.0,
             cat: str = "recon", first_ts: float | None = None) -> Finding:
    return Finding(
        category=cat, severity=sev, title=f"test {cat}", basis="measured",
        key=key, ts=ts, first_ts=first_ts, asset="app", src="1.2.3.4", entity="1.2.3.4",
    )


class TestPolicy(unittest.TestCase):
    def test_min_severity_suppression(self) -> None:
        cfg = default_config(policy={"min_severity": "medium", "kill_switch_file": ""})
        pol = Policy(cfg)
        d = pol.decide(_finding(sev="low"))
        self.assertEqual(d.action, "suppress")
        self.assertIn("min_severity", d.reason)
        d2 = pol.decide(_finding(sev="medium"))
        self.assertEqual(d2.action, "notify")
        assert d2.alert is not None
        self.assertEqual(d2.alert["type"], "new")

    def test_dedupe_update_reminder_and_expiry_fresh_id(self) -> None:
        cfg = default_config(policy={
            "dedupe_window_s": 300,
            "reminder_s": 900,
            "kill_switch_file": "",
        })
        pol = Policy(cfg)

        # 1. First hit -> new.
        d1 = pol.decide(_finding(sev="medium", ts=1000.0))
        self.assertEqual(d1.action, "notify")
        self.assertEqual(d1.alert_type, "new")
        id1 = d1.alert["id"]

        # 2. Same severity within 300s -> suppressed.
        d2 = pol.decide(_finding(sev="medium", ts=1100.0))
        self.assertEqual(d2.action, "suppress")

        # 3. Higher severity within dedupe window -> update, same id.
        d3 = pol.decide(_finding(sev="high", ts=1200.0))
        self.assertEqual(d3.action, "notify")
        self.assertEqual(d3.alert_type, "update")
        self.assertEqual(d3.alert["id"], id1)
        self.assertEqual(d3.alert["severity"], "high")

        # 4. Keep hitting every 200s (within dedupe_window_s=300) until >= 900s since last_sent (1200).
        for t in (1400.0, 1600.0, 1800.0, 2000.0):
            ds = pol.decide(_finding(sev="high", ts=t))
            self.assertEqual(ds.action, "suppress")

        # At t=2100.0, last_hit was 2000.0 (<=300s) and t - last_sent = 900s >= reminder_s -> reminder!
        d_rem = pol.decide(_finding(sev="high", ts=2100.0))
        self.assertEqual(d_rem.action, "notify")
        self.assertEqual(d_rem.alert_type, "reminder")
        self.assertEqual(d_rem.alert["id"], id1)

        # 5. Silence > dedupe_window_s (300s): t=2500 -> new with FRESH id even if first_ts is old.
        d_new = pol.decide(_finding(sev="medium", ts=2500.0, first_ts=1000.0))
        self.assertEqual(d_new.action, "notify")
        self.assertEqual(d_new.alert_type, "new")
        self.assertNotEqual(d_new.alert["id"], id1)

    def test_hourly_caps_critical_exempt_and_suppressed_before(self) -> None:
        cfg = default_config(policy={
            "max_alerts_per_hour": 2,
            "max_critical_per_hour": 1,
            "kill_switch_file": "",
        })
        pol = Policy(cfg)

        # Fill non-critical hourly cap (2).
        self.assertEqual(pol.decide(_finding(key="k1", sev="medium", ts=100.0)).action, "notify")
        self.assertEqual(pol.decide(_finding(key="k2", sev="high", ts=110.0)).action, "notify")

        # 3rd and 4th non-critical -> suppressed by hourly rate cap.
        c1 = pol.decide(_finding(key="k3", sev="medium", ts=120.0))
        c2 = pol.decide(_finding(key="k4", sev="high", ts=130.0))
        self.assertEqual(c1.action, "suppress")
        self.assertEqual(c1.reason, "hourly rate cap")
        self.assertEqual(c2.action, "suppress")

        # Critical is EXEMPT from non-critical cap, and carries suppressed_before=2!
        crit = pol.decide(_finding(key="kc1", sev="critical", ts=140.0, cat="exploit-success"))
        self.assertEqual(crit.action, "notify")
        assert crit.alert is not None
        self.assertEqual(crit.alert["suppressed_before"], 2)

        # 2nd critical hits max_critical_per_hour (1).
        crit2 = pol.decide(_finding(key="kc2", sev="critical", ts=150.0, cat="exploit-success"))
        self.assertEqual(crit2.action, "suppress")
        self.assertEqual(crit2.reason, "hourly rate cap")

        # After 1 hour rolls over, delivery works again and reports suppressed_before=1.
        later = pol.decide(_finding(key="k5", sev="medium", ts=3800.0))
        self.assertEqual(later.action, "notify")
        assert later.alert is not None
        self.assertEqual(later.alert["suppressed_before"], 1)

    def test_kill_switch_sets_outbound_false(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ks = os.path.join(td, "KILL")
            cfg = default_config(policy={"kill_switch_file": ks})
            pol = Policy(cfg)
            d1 = pol.decide(_finding(key="a", ts=100.0))
            assert d1.alert is not None
            self.assertTrue(d1.alert["policy"]["outbound"])
            with open(ks, "w", encoding="utf-8") as fh:
                fh.write("stop\n")
            d2 = pol.decide(_finding(key="b", ts=101.0))
            assert d2.alert is not None
            self.assertFalse(d2.alert["policy"]["outbound"])

    def test_snapshot_restore(self) -> None:
        cfg = default_config(policy={"kill_switch_file": ""})
        p1 = Policy(cfg)
        d1 = p1.decide(_finding(key="k", sev="medium", ts=500.0))
        snap = p1.snapshot()

        p2 = Policy(cfg)
        p2.restore(snap)
        # Same key within dedupe window should still be suppressed.
        self.assertEqual(p2.decide(_finding(key="k", sev="medium", ts=550.0)).action, "suppress")
        # Raised severity should produce update with same id.
        u = p2.decide(_finding(key="k", sev="high", ts=560.0))
        self.assertEqual(u.alert_type, "update")
        self.assertEqual(u.alert["id"], d1.alert["id"])


if __name__ == "__main__":
    unittest.main()
