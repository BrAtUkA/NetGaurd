"""
NetGuard - replay-mode supervisor (demo mode).

Feeds CIC-IDS rows through the live inference engine at a paced rate so
the dashboard shows alerts firing naturally — perfect for demos where
running a real attack isn't feasible (no Kali VM handy, viva panel, etc).

Runs as an asyncio task inside the FastAPI process. Same lifecycle
contract as CaptureWorker (start / stop / status). Uses whichever
inference track is currently selected (Track C / D / etc.) — replay
flows are scored by the real model so the alerts that fire are real
model output, not fake.

Datasets are CSVs in `backend/data/cicids2017/` and `cicids2018/`. The
scenario layer pre-defines curated row mixes (attack-heavy slices,
mixed traffic, single-class focus) so the operator can pick a story.
"""

from __future__ import annotations

import asyncio
import logging
import random
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np
import pandas as pd

from app.db.alert_store import AlertStore
from app.db.flow_store import FlowStore, build_flow_doc
from app.ml.inference import InferenceEngine, resolve_models_dir
from app.ml.track_d_labels import normalize_label

logger = logging.getLogger(__name__)


# =============================================================================
# Dataset catalogue
# =============================================================================

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent


@dataclass
class ReplayDataset:
    id: str
    name: str
    description: str
    csv_path: Optional[Path] = None
    attack_label_filter: Optional[str] = None   # if set, replay only rows with this canonical label
    mix_benign_ratio: float = 0.4                 # fraction of rows that should be benign
    n_rows: int = 600                             # max rows to replay
    # Dynamic mode: alternates between a benign baseline and timed attack bursts
    # to make a replay feel like an organic stream of traffic punctuated by
    # discrete attack campaigns. csv_path is unused in this mode — replay_runner
    # reads the multiple per-attack CSVs directly.
    dynamic: bool = False


def _build_catalogue() -> list[ReplayDataset]:
    """Curated demo datasets, ordered for impact."""
    d17 = _BACKEND_DIR / "data" / "cicids2017"
    d18 = _BACKEND_DIR / "data" / "cicids2018"
    cat = []
    if (d17 / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_ddos",
            name="CICIDS-2017 — DDoS afternoon",
            description="Friday afternoon DDoS attack against an internal web server. "
                        "Mix of high-volume DDoS flows + normal background.",
            csv_path=d17 / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
            attack_label_filter="DDoS",
            mix_benign_ratio=0.30, n_rows=500,
        ))
    if (d17 / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_portscan",
            name="CICIDS-2017 — PortScan afternoon",
            description="Friday afternoon port scan campaign against a target host. "
                        "Many short flows touching many destination ports.",
            csv_path=d17 / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
            attack_label_filter="PortScan",
            mix_benign_ratio=0.30, n_rows=500,
        ))
    if (d17 / "Wednesday-workingHours.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_dos",
            name="CICIDS-2017 — DoS day (Wednesday)",
            description="Mix of DoS variants — Hulk, GoldenEye, Slowloris, Slowhttptest.",
            csv_path=d17 / "Wednesday-workingHours.pcap_ISCX.csv",
            attack_label_filter="DoS",
            mix_benign_ratio=0.40, n_rows=500,
        ))
    if (d17 / "Tuesday-WorkingHours.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_bruteforce",
            name="CICIDS-2017 — Brute force day (Tuesday)",
            description="SSH and FTP credential-stuffing attacks. "
                        "Many short flows to a single dst:22 / dst:21.",
            csv_path=d17 / "Tuesday-WorkingHours.pcap_ISCX.csv",
            attack_label_filter="BruteForce",
            mix_benign_ratio=0.40, n_rows=500,
        ))
    if (d17 / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_web",
            name="CICIDS-2017 — Web attacks morning",
            description="Web app attacks: SQL injection, XSS, brute force on login.",
            csv_path=d17 / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
            attack_label_filter="WebAttack",
            mix_benign_ratio=0.45, n_rows=400,
        ))
    if (d17 / "Friday-WorkingHours-Morning.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_bot",
            name="CICIDS-2017 — Botnet morning (Bot)",
            description="Bot C&C communication traffic. Subtle, low-volume.",
            csv_path=d17 / "Friday-WorkingHours-Morning.pcap_ISCX.csv",
            attack_label_filter="Bot",
            mix_benign_ratio=0.50, n_rows=400,
        ))
    if (d17 / "Monday-WorkingHours.pcap_ISCX.csv").exists():
        cat.append(ReplayDataset(
            id="cic2017_benign",
            name="CICIDS-2017 — Benign baseline (Monday)",
            description="Pure benign traffic baseline. The IDS should fire ZERO alerts. "
                        "Good for demonstrating low false-positive rate.",
            csv_path=d17 / "Monday-WorkingHours.pcap_ISCX.csv",
            attack_label_filter=None,
            mix_benign_ratio=1.0, n_rows=400,
        ))
    # 2018 mixed
    if (d18 / "02-15-2018.csv").exists():
        cat.append(ReplayDataset(
            id="cic2018_mixed",
            name="CICIDS-2018 — Mixed attack day",
            description="Cross-year data (2018) — verifies generalization. "
                        "Mix of DoS GoldenEye + Slowloris attacks.",
            csv_path=d18 / "02-15-2018.csv",
            attack_label_filter=None,
            mix_benign_ratio=0.40, n_rows=500,
        ))
    # Dynamic mixed — benign-heavy baseline punctuated by attack bursts.
    # The crowd-favourite for live demos: looks like real traffic, then every
    # 10-25 s an attack flares up, the dashboard lights up for ~5 s, then
    # things settle again. Reads from multiple CSVs internally.
    cat.append(ReplayDataset(
        id="dynamic_mixed",
        name="Dynamic — organic traffic with attack bursts",
        description="Benign baseline (≈85% of flows) with attack bursts injected every "
                    "10–25 s — PortScan, DDoS, DoS, BruteForce rotating. Best demo mode "
                    "for showing the IDS reacting to events as they happen.",
        attack_label_filter=None,
        mix_benign_ratio=0.85, n_rows=2000,
        dynamic=True,
    ))
    return cat


CATALOGUE: dict[str, ReplayDataset] = {d.id: d for d in _build_catalogue()}


def list_datasets() -> list[dict]:
    """Public catalogue for the dashboard."""
    return [
        {
            "id": d.id, "name": d.name, "description": d.description,
            "approx_flows": d.n_rows,
            "attack_focus": d.attack_label_filter or "mixed/benign",
        }
        for d in CATALOGUE.values()
    ]


# =============================================================================
# Status
# =============================================================================

STATE_IDLE = "idle"
STATE_RUNNING = "running"
STATE_FINISHED = "finished"
STATE_ERROR = "error"


@dataclass
class ReplayStatus:
    state: str
    dataset: Optional[str] = None
    track: Optional[str] = None
    flows_seen: int = 0
    alerts_emitted: int = 0
    started_at: Optional[float] = None
    stopped_at: Optional[float] = None
    total_planned: int = 0
    speed_per_sec: float = 0
    error: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "state": self.state, "dataset": self.dataset, "track": self.track,
            "flows_seen": self.flows_seen, "alerts_emitted": self.alerts_emitted,
            "started_at": self.started_at, "stopped_at": self.stopped_at,
            "total_planned": self.total_planned, "speed_per_sec": self.speed_per_sec,
            "error": self.error,
            # Match capture_worker shape so the dashboard's existing capture-status
            # consumer can show replay state without code changes
            "interface": f"replay:{self.dataset}" if self.dataset else None,
            "pid": None, "exit_code": None,
        }


# =============================================================================
# ReplayWorker
# =============================================================================

class ReplayWorker:
    """Asyncio-task-based replay supervisor. Reads CSV chunks, scores each
    row through a fresh InferenceEngine instance, and inserts flows +
    alerts into MongoDB at a paced rate so the dashboard's WebSocket /
    change-stream pipeline lights up naturally."""

    def __init__(self, flow_store: FlowStore, alert_store: AlertStore):
        self.flow_store = flow_store
        self.alert_store = alert_store

        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        self._lock = threading.Lock()
        self._status = ReplayStatus(state=STATE_IDLE)

    # -------------------------------------------------------------------------
    # Lifecycle
    # -------------------------------------------------------------------------

    async def start(self, dataset_id: str, track: str = "auto",
                    speed_per_sec: float = 8.0) -> ReplayStatus:
        if dataset_id not in CATALOGUE:
            raise ValueError(f"unknown dataset_id: {dataset_id}")
        with self._lock:
            if self._task is not None and not self._task.done():
                raise RuntimeError("replay is already running; stop it first")
            self._stop_event = asyncio.Event()
            self._status = ReplayStatus(
                state=STATE_RUNNING, dataset=dataset_id, track=track,
                started_at=time.time(), total_planned=CATALOGUE[dataset_id].n_rows,
                speed_per_sec=speed_per_sec,
            )

        self._task = asyncio.create_task(
            self._run(dataset_id, track, speed_per_sec),
            name=f"replay::{dataset_id}",
        )
        return self._status

    async def stop(self, timeout: float = 5.0) -> ReplayStatus:
        with self._lock:
            if self._task is None:
                return self._status
            self._stop_event.set()
        try:
            await asyncio.wait_for(self._task, timeout=timeout)
        except asyncio.TimeoutError:
            self._task.cancel()
        with self._lock:
            self._task = None
            if self._status.state == STATE_RUNNING:
                self._status.state = STATE_IDLE
            self._status.stopped_at = time.time()
            return self._status

    def status(self) -> ReplayStatus:
        with self._lock:
            return self._status

    # -------------------------------------------------------------------------
    # Replay loop
    # -------------------------------------------------------------------------

    async def _run(self, dataset_id: str, track: str, speed_per_sec: float):
        try:
            await asyncio.to_thread(
                self._run_blocking, dataset_id, track, speed_per_sec,
            )
        except Exception as e:
            logger.exception("replay error: %s", e)
            with self._lock:
                self._status.state = STATE_ERROR
                self._status.error = str(e)
                self._status.stopped_at = time.time()
        else:
            with self._lock:
                if self._status.state == STATE_RUNNING:
                    self._status.state = STATE_FINISHED
                self._status.stopped_at = time.time()

    def _run_blocking(self, dataset_id: str, track: str, speed_per_sec: float):
        """The actual replay loop. Runs in a worker thread."""
        ds = CATALOGUE[dataset_id]

        # ---- Load model ----
        models_dir = resolve_models_dir(track if track and track != "auto" else None)
        is_track_d = (models_dir.name == "models_d")
        logger.info("Replay loading track from %s (track=%s, is_D=%s)",
                    models_dir, track, is_track_d)
        eng_kwargs = {}
        if is_track_d:
            eng_kwargs["anomaly_alerts_enabled"] = True
        else:
            eng_kwargs["anomaly_alerts_enabled"] = False
            eng_kwargs["anomaly_threshold"] = 200.0
        engine = InferenceEngine(models_dir=models_dir, **eng_kwargs)

        # ---- Dynamic mode short-circuits to its own loop ----
        if ds.dynamic:
            return self._run_dynamic(engine, ds, speed_per_sec)

        # ---- Sample rows from the CSV ----
        df = pd.read_csv(ds.csv_path, low_memory=False, encoding="utf-8",
                         encoding_errors="replace")
        df.columns = df.columns.str.strip()
        label_cands = [c for c in df.columns if c.strip().lower() == "label"]
        if not label_cands:
            raise RuntimeError(f"CSV {ds.csv_path.name} has no Label column")
        df = df.rename(columns={label_cands[0]: "__raw_label"})
        df["__canon_label"] = df["__raw_label"].apply(normalize_label)
        df = df[df["__canon_label"].notna()]

        # Curated mix: take ~n_rows × (1 - mix_benign_ratio) from attack class,
        # and the rest from benign
        n_attack = int(ds.n_rows * (1 - ds.mix_benign_ratio))
        n_benign = ds.n_rows - n_attack

        attack_pool = df[df["__canon_label"] != "BENIGN"]
        benign_pool = df[df["__canon_label"] == "BENIGN"]

        if ds.attack_label_filter:
            specific = df[df["__canon_label"] == ds.attack_label_filter]
            if len(specific) >= n_attack:
                attack_pool = specific

        rng = np.random.RandomState(42)
        attack_sample = attack_pool.sample(
            n=min(n_attack, len(attack_pool)),
            random_state=rng.randint(0, 2**31),
        ) if len(attack_pool) > 0 else pd.DataFrame()
        benign_sample = benign_pool.sample(
            n=min(n_benign, len(benign_pool)),
            random_state=rng.randint(0, 2**31),
        ) if len(benign_pool) > 0 else pd.DataFrame()
        replay_df = pd.concat([attack_sample, benign_sample], ignore_index=True)
        replay_df = replay_df.sample(frac=1.0, random_state=rng.randint(0, 2**31)).reset_index(drop=True)
        logger.info("Replay: %s — %d rows (%d attack / %d benign), pace=%.1f fps",
                    ds.name, len(replay_df), len(attack_sample), len(benign_sample),
                    speed_per_sec)

        # ---- Synthesize identities for each row ----
        # Attacker pool — small set so behavioral detector sees a real pattern
        attackers = [f"203.0.113.{(i % 5) + 10}" for i in range(5)]
        victims = ["192.168.1.5", "192.168.1.6", "192.168.1.7", "192.168.1.8"]
        benign_srcs = [f"192.168.1.{i + 10}" for i in range(20)]
        benign_dsts = ["8.8.8.8", "1.1.1.1", "142.250.71.106", "151.101.193.91"]

        # ---- Replay loop with pacing ----
        delay = 1.0 / max(0.1, speed_per_sec)
        n_flows = 0
        n_alerts = 0
        t0 = time.time()
        for i, (_, row) in enumerate(replay_df.iterrows()):
            if self._stop_event.is_set():
                logger.info("Replay stop requested at row %d", i)
                break
            label = row["__canon_label"]
            is_attack = (label != "BENIGN")

            # Identity
            if is_attack:
                src_ip = attackers[i % len(attackers)]
                dst_ip = victims[i % len(victims)]
            else:
                src_ip = benign_srcs[i % len(benign_srcs)]
                dst_ip = benign_dsts[i % len(benign_dsts)]

            # Sensible port assignment per attack type
            if label == "PortScan":
                dst_port = (i % 1000) + 1
            elif label == "BruteForce":
                dst_port = 22 if i % 2 == 0 else 21
            elif label in ("DoS", "DDoS"):
                dst_port = 80
            elif label == "WebAttack":
                dst_port = 443 if i % 2 == 0 else 80
            else:
                dst_port = int(row.get("Destination Port", 80) or 80)
            try:
                dst_port = int(dst_port)
            except (ValueError, TypeError):
                dst_port = 80

            identity = {
                "src_ip": src_ip, "src_port": int(40000 + (i * 31) % 25000),
                "dst_ip": dst_ip, "dst_port": dst_port,
                "protocol_num": 6, "protocol_name": "TCP",
                "timestamp_ms": int(time.time() * 1000),
            }

            # Feature dict from CIC row
            def _safe(v, d=0):
                try:
                    if pd.isna(v):
                        return d
                    return float(v)
                except Exception:
                    return d
            feat = {c: _safe(row.get(c, 0)) for c in engine.feature_names}
            flow_stats = {
                "duration_ms":   _safe(row.get("Flow Duration", 0)) / 1000.0,
                "total_packets": int(_safe(row.get("Total Fwd Packets", 0))
                                     + _safe(row.get("Total Backward Packets", 0))),
                "total_bytes":   int(_safe(row.get("Total Length of Fwd Packets", 0))
                                     + _safe(row.get("Total Length of Bwd Packets", 0))),
                "fwd_packets":   int(_safe(row.get("Total Fwd Packets", 0))),
                "bwd_packets":   int(_safe(row.get("Total Backward Packets", 0))),
                "syn_count":     int(_safe(row.get("SYN Flag Count", 0))),
                "rst_count":     int(_safe(row.get("RST Flag Count", 0))),
                "fin_count":     int(_safe(row.get("FIN Flag Count", 0))),
            }

            try:
                alert = engine.classify_feature_dict(
                    feat, identity=identity, flow_stats=flow_stats,
                )
            except Exception as e:
                logger.warning("classify failed on row %d: %s", i, e)
                alert = None

            # Persist: flow doc always, alert doc if fired
            pred_dict = (alert.to_mongo_dict() if alert is not None else None)
            try:
                _, scores = engine.classify_with_scores.__wrapped__(engine, type("F", (), {})())  if False else (None, None)  # noqa
            except Exception:
                scores = None
            try:
                self.flow_store.insert_one(
                    build_flow_doc(identity, flow_stats, pred_dict, scores=scores)
                )
            except Exception as e:
                logger.warning("flow insert failed: %s", e)
            if alert is not None:
                try:
                    self.alert_store.insert_one(alert)
                    n_alerts += 1
                except Exception as e:
                    logger.warning("alert insert failed: %s", e)

            n_flows += 1
            with self._lock:
                self._status.flows_seen = n_flows
                self._status.alerts_emitted = n_alerts

            # Pace
            elapsed = time.time() - t0
            expected = (i + 1) * delay
            sleep_for = expected - elapsed
            if sleep_for > 0:
                time.sleep(sleep_for)

        logger.info("Replay finished: flows=%d alerts=%d in %.1fs",
                    n_flows, n_alerts, time.time() - t0)

    # -------------------------------------------------------------------------
    # Dynamic replay — benign baseline with timed attack bursts
    # -------------------------------------------------------------------------

    def _run_dynamic(self, engine: InferenceEngine, ds: ReplayDataset, speed_per_sec: float):
        """
        Dynamic / organic replay mode.

        Plays mostly-benign traffic at the requested pace, then every
        10-25 seconds opens a 4-8 second "attack window" where flows
        from a randomly-picked attack class are streamed. After the
        window, things settle back to benign baseline.

        The attack class rotates each burst, so over a 5-minute demo
        you'll see PortScan, DDoS, BruteForce, DoS all surface at
        different moments. Feels like real traffic with discrete
        attack campaigns happening to a busy network.
        """
        # ---- Load source pools ----
        benign_pool = self._load_pool(
            _BACKEND_DIR / "data" / "cicids2017" / "Monday-WorkingHours.pcap_ISCX.csv",
            "BENIGN",
            max_rows=5000,
        )
        attack_pools: dict[str, pd.DataFrame] = {}
        attack_sources = [
            ("PortScan",   _BACKEND_DIR / "data" / "cicids2017" / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"),
            ("DDoS",       _BACKEND_DIR / "data" / "cicids2017" / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"),
            ("BruteForce", _BACKEND_DIR / "data" / "cicids2017" / "Tuesday-WorkingHours.pcap_ISCX.csv"),
            ("DoS",        _BACKEND_DIR / "data" / "cicids2017" / "Wednesday-workingHours.pcap_ISCX.csv"),
        ]
        for label, p in attack_sources:
            if p.exists():
                attack_pools[label] = self._load_pool(p, label, max_rows=2000)
        if not attack_pools:
            raise RuntimeError("dynamic replay needs at least one attack pool")

        if benign_pool.empty:
            raise RuntimeError("dynamic replay needs a benign pool")

        # ---- Identity pools ----
        rng = random.Random(int(time.time()))
        benign_srcs = [f"192.168.1.{i + 10}" for i in range(30)]
        benign_dsts = ["8.8.8.8", "1.1.1.1", "142.250.71.106", "151.101.193.91",
                       "104.18.95.41", "162.159.61.3", "199.232.215.52"]
        attacker_pool = [f"203.0.113.{i + 10}" for i in range(5)]
        victims = ["192.168.1.5", "192.168.1.6", "192.168.1.7", "192.168.1.8"]

        # ---- Run loop ----
        delay = 1.0 / max(0.1, speed_per_sec)
        n_flows = 0
        n_alerts = 0
        t_start = time.time()
        # Plan first burst 10-25 s in
        next_burst_at = t_start + rng.uniform(10, 25)
        burst_active_until = 0.0
        burst_label = None
        attack_classes = list(attack_pools.keys())
        n_bursts = 0

        # Total runtime budget: roughly n_rows × delay seconds, capped to 30 minutes
        deadline = t_start + min(ds.n_rows * delay, 1800)

        while time.time() < deadline and not self._stop_event.is_set():
            now = time.time()

            # Should we start a burst?
            if now >= next_burst_at and burst_active_until <= now:
                burst_label = rng.choice(attack_classes)
                burst_active_until = now + rng.uniform(4, 8)
                n_bursts += 1
                logger.info("Dynamic burst #%d: %s for ~%.0fs at +%.0fs",
                            n_bursts, burst_label,
                            burst_active_until - now, now - t_start)
                next_burst_at = burst_active_until + rng.uniform(10, 25)

            in_burst = now < burst_active_until
            label = burst_label if in_burst else "BENIGN"
            pool = attack_pools[label] if in_burst else benign_pool
            if pool.empty:
                time.sleep(delay)
                continue
            row = pool.iloc[rng.randrange(len(pool))]

            # Identity
            if in_burst:
                src_ip = attacker_pool[n_bursts % len(attacker_pool)]
                dst_ip = victims[n_flows % len(victims)]
                if label == "PortScan":
                    dst_port = (n_flows % 1000) + 1
                elif label == "BruteForce":
                    dst_port = 22 if n_flows % 2 == 0 else 21
                elif label in ("DoS", "DDoS"):
                    dst_port = 80
                else:
                    try:
                        dst_port = int(row.get("Destination Port", 80) or 80)
                    except Exception:
                        dst_port = 80
            else:
                src_ip = benign_srcs[n_flows % len(benign_srcs)]
                dst_ip = benign_dsts[n_flows % len(benign_dsts)]
                try:
                    dst_port = int(row.get("Destination Port", 443) or 443)
                except Exception:
                    dst_port = 443

            identity = {
                "src_ip": src_ip, "src_port": int(40000 + (n_flows * 31) % 25000),
                "dst_ip": dst_ip, "dst_port": dst_port,
                "protocol_num": 6, "protocol_name": "TCP",
                "timestamp_ms": int(time.time() * 1000),
            }

            def _safe(v, d=0):
                try:
                    if pd.isna(v):
                        return d
                    return float(v)
                except Exception:
                    return d
            feat = {c: _safe(row.get(c, 0)) for c in engine.feature_names}
            flow_stats = {
                "duration_ms":   _safe(row.get("Flow Duration", 0)) / 1000.0,
                "total_packets": int(_safe(row.get("Total Fwd Packets", 0))
                                     + _safe(row.get("Total Backward Packets", 0))),
                "total_bytes":   int(_safe(row.get("Total Length of Fwd Packets", 0))
                                     + _safe(row.get("Total Length of Bwd Packets", 0))),
                "fwd_packets":   int(_safe(row.get("Total Fwd Packets", 0))),
                "bwd_packets":   int(_safe(row.get("Total Backward Packets", 0))),
                "syn_count":     int(_safe(row.get("SYN Flag Count", 0))),
                "rst_count":     int(_safe(row.get("RST Flag Count", 0))),
                "fin_count":     int(_safe(row.get("FIN Flag Count", 0))),
            }
            try:
                alert = engine.classify_feature_dict(
                    feat, identity=identity, flow_stats=flow_stats,
                )
            except Exception as e:
                logger.warning("dynamic classify failed: %s", e)
                alert = None

            pred_dict = (alert.to_mongo_dict() if alert is not None else None)
            try:
                self.flow_store.insert_one(
                    build_flow_doc(identity, flow_stats, pred_dict, scores=None)
                )
            except Exception as e:
                logger.warning("flow insert failed: %s", e)
            if alert is not None:
                try:
                    self.alert_store.insert_one(alert)
                    n_alerts += 1
                except Exception as e:
                    logger.warning("alert insert failed: %s", e)

            n_flows += 1
            with self._lock:
                self._status.flows_seen = n_flows
                self._status.alerts_emitted = n_alerts

            # Pace
            time.sleep(delay)

        logger.info("Dynamic replay finished: flows=%d alerts=%d bursts=%d in %.1fs",
                    n_flows, n_alerts, n_bursts, time.time() - t_start)

    def _load_pool(self, csv_path: Path, label_filter: str, max_rows: int = 5000) -> pd.DataFrame:
        """Sample up to max_rows of a specific canonical label from a CSV."""
        if not csv_path.exists():
            return pd.DataFrame()
        df = pd.read_csv(csv_path, low_memory=False, encoding="utf-8",
                         encoding_errors="replace")
        df.columns = df.columns.str.strip()
        label_cands = [c for c in df.columns if c.strip().lower() == "label"]
        if not label_cands:
            return pd.DataFrame()
        df = df.rename(columns={label_cands[0]: "__raw_label"})
        df["__canon_label"] = df["__raw_label"].apply(normalize_label)
        if label_filter == "BENIGN":
            sub = df[df["__canon_label"] == "BENIGN"]
        else:
            sub = df[df["__canon_label"] == label_filter]
            if sub.empty:
                sub = df[df["__canon_label"].notna() & (df["__canon_label"] != "BENIGN")]
        if len(sub) > max_rows:
            sub = sub.sample(n=max_rows, random_state=42)
        return sub.reset_index(drop=True)
