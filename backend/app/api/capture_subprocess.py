"""
NetGuard - capture subprocess entry point.

Runs in isolation from the FastAPI parent process so that NFStream's
libpcap cleanup at thread/process exit (which can crash the host
Python interpreter on Windows) only takes down THIS process — the API
stays up. Communication with the parent is implicit: the subprocess
writes flows + alerts directly to MongoDB; the parent's WebSocket
layer subscribes to the same Mongo's change stream, so it sees the
results in real-time without any IPC plumbing.

Started by `CaptureSupervisor.start()`:

    python -m app.api.capture_subprocess \
        --interface "Ethernet" \
        --duration 60

Stopped by:
    proc.send_signal(signal.CTRL_BREAK_EVENT)   # Windows
    proc.terminate()                            # POSIX

Either signal sets a flag the main loop checks after each yielded
flow, so the worst-case stop latency is ~one flow's idle_timeout.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import time
from pathlib import Path

# UTF-8 stdout (Windows)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  capture-subproc  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

_stop_requested = False


def _on_signal(signum, frame):
    global _stop_requested
    logger.info("Received signal %s — stopping after current flow", signum)
    _stop_requested = True


def main():
    ap = argparse.ArgumentParser(description="NetGuard capture subprocess")
    ap.add_argument("--interface", required=True,
                    help="Friendly name (e.g. 'Ethernet') or NPF device path")
    ap.add_argument("--duration", type=int, default=None,
                    help="Max capture seconds (capture exits cleanly after this)")
    args = ap.parse_args()

    # Cooperative shutdown signals
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _on_signal)

    # Locally-scoped imports so a missing nfstream / npcap surfaces here
    # rather than in the parent process.
    from app.capture._npcap_setup import ensure_npcap_dll_path, resolve_interface
    ensure_npcap_dll_path()

    try:
        npf = resolve_interface(args.interface)
    except ValueError as e:
        logger.error("interface resolution failed: %s", e)
        sys.exit(2)

    from nfstream import NFStreamer
    from app.capture.nfstream_plugins import get_netguard_plugins
    from app.ml.inference import InferenceEngine
    from app.processing.flow_processor import FlowProcessor

    logger.info("Loading inference engine and stores...")
    # Layer 2 of the triple-layer detection: enable K-Means anomaly alerts
    # with a raised threshold. The lab-trained threshold (~10.95) FPs hard
    # on home traffic (multicast discovery, P2P inbound). Empirical
    # observation: real attack flows score K-Means distance >= 50; benign
    # home traffic mostly scores <20 with occasional multicast hits at
    # 16-47. A floor of 50 gives clean separation on observed data; the
    # adaptive baseline will refine it over time using observed benign p99.
    # Layer 2 status: K-Means anomaly *score* is still computed for every
    # flow and recorded as forensic metadata; standalone alerts are DISABLED
    # because the lab-trained K-Means manifold cannot distinguish real
    # attack bursts from legit bulk-HTTPS / CDN traffic on home networks.
    # Observed overlap:
    #   - Attack flows (HTTP burst):       km 670-790
    #   - Legit Cloudflare/CDN streams:    km 200-1300
    #   - Legit video streams:             km 700-2100
    # No threshold separates them cleanly. The HTTP-burst-shape attack we
    # wanted Layer 2 to catch is now handled by Layer 3's ConcentratedBurst
    # rule instead, which uses flow-count behavior (not flow shape) as the
    # discriminator — that signal is unambiguous.
    # Track resolution: NETGUARD_TRACK env var or auto-detect.
    # Prefer Track D if it's fully trained + validated; else fall back
    # to the Track C config that journal 014 documented.
    from app.ml.inference import resolve_models_dir
    models_dir = resolve_models_dir()
    is_track_d = models_dir.name == "models_d"
    logger.info("  models_dir: %s  (track=%s)", models_dir, "D" if is_track_d else "C")

    if is_track_d:
        # Track D: K-Means refit on combined benign manifold (includes home).
        # Originally we enabled anomaly alerts here, expecting Track D's home
        # benign training to fix the cross-distribution issue. Empirical
        # observation on idle home traffic disproved it: Cloudflare QUIC,
        # multicast WS-Discovery (239.255.255.250:3702), long-lived HTTPS
        # keepalives, and one-off Google connections all sit outside the
        # learned benign manifold and fire ANOMALY alerts. The K-Means
        # distance is still computed and stored on every flow for forensic
        # use — only the standalone alert is suppressed.
        engine = InferenceEngine(
            models_dir=models_dir,
            anomaly_alerts_enabled=False,
        )
    else:
        # Legacy Track C — keep the journal-014 tuning verbatim.
        engine = InferenceEngine(
            models_dir=models_dir,
            anomaly_alerts_enabled=False,
            anomaly_threshold=200.0,
        )
    processor = FlowProcessor(engine=engine)

    logger.info("Capture starting: %s -> %s (duration=%s)", args.interface, npf, args.duration)
    streamer = NFStreamer(
        source=npf,
        statistical_analysis=True,
        udps=get_netguard_plugins(),
        idle_timeout=10,
        active_timeout=args.duration or 1800,
    )

    deadline = (time.time() + args.duration) if args.duration else None
    n_flows = 0
    n_alerts = 0
    last_log_time = time.time()

    try:
        for flow in streamer:
            n_flows += 1
            alert = processor.process(flow)
            if alert is not None:
                n_alerts += 1
            now = time.time()
            if now - last_log_time >= 5.0:
                logger.info("flows=%d  alerts=%d  state=running", n_flows, n_alerts)
                last_log_time = now
            if _stop_requested:
                logger.info("Stop signal honored")
                break
            if deadline is not None and now > deadline:
                logger.info("Duration limit reached (%ds)", args.duration)
                break
    except Exception as e:
        logger.exception("Capture loop crashed: %s", e)
        sys.exit(1)
    finally:
        logger.info("Capture exiting: flows=%d alerts=%d", n_flows, n_alerts)


if __name__ == "__main__":
    main()
