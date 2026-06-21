"""
NetGuard - benign-traffic data collector for Track D training.

Standalone NFStream capture that writes EVERY flow's full 69-feature vector
plus identity + timestamps to a CSV file. Crash-safe: rows are flushed to
disk every N flows (default 200), so a 4-hour collection session that
crashes at hour 3.9 still has ~3.9 hours of usable training data.

DESIGN NOTES
============

* Runs INDEPENDENTLY of the live NetGuard backend. Stop NetGuard's capture
  first; this script binds to the same NIC and would otherwise compete.

* Uses the exact same NFStream config + plugins as production capture, so
  the captured feature distributions match what the deployed model sees.

* Writes raw 69 CICIDS features (the ones Track C's model uses). The
  contextual features (FlowContextTracker) are NOT computed here — they're
  computed at training time from the chronologically-sorted CSV. This
  decouples capture from feature engineering: future Track E can add more
  features without re-capturing.

* All flows are labeled with whatever you pass via `--label`. Default is
  BENIGN. You can change it for attack-data captures.

* Output is append-mode CSV. You can run multiple sessions to the same
  file, or split sessions into separate files for different time windows
  and merge them in the training pipeline.

* The script preserves the FULL flow identity (src_ip, src_port, dst_ip,
  dst_port, protocol, timestamp_ms) as `__id_*` columns so the training
  pipeline can:
    - Compute contextual features by sorting on timestamp
    - Filter out flows you don't want (e.g. one specific src_ip)
    - Sanity-check the dataset

USAGE
=====

    # 1. Stop NetGuard's capture (so we don't conflict on the NIC):
    #    Click "Stop" in the dashboard, or:
    #    Invoke-RestMethod http://127.0.0.1:8000/api/capture/stop -Method Post

    # 2. Start collection (must be elevated for live capture):
    cd F:\\NetGaurd\\backend
    python scripts\\collect_benign.py --interface Ethernet --label BENIGN

    # 3. Use the PC normally — browse, game, stream, whatever.
    #    DO NOT run nmap/hping/hydra during this session.
    #    Background OS chatter is fine and wanted.

    # 4. When done, Ctrl-C the script. It will flush the last batch and
    #    print a summary.
"""

from __future__ import annotations

import argparse
import csv
import logging
import os
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

_BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_BACKEND_DIR))

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  collect-benign  %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

_stop = False


def _on_signal(signum, frame):
    global _stop
    if not _stop:
        logger.info("Caught signal %s — finishing current flow then flushing", signum)
        _stop = True
    else:
        logger.warning("Second signal — exiting immediately")
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--interface", required=True,
                    help="Friendly name (e.g. 'Ethernet') or NPF device path")
    ap.add_argument("--label", default="BENIGN",
                    help="Label written to every flow (default: BENIGN)")
    ap.add_argument("--output", default=None,
                    help="Output CSV path. Default: backend/data/home_capture/<ts>_<label>.csv")
    ap.add_argument("--flush-every", type=int, default=200,
                    help="Flush to disk after this many flows (default 200)")
    ap.add_argument("--duration", type=int, default=None,
                    help="Stop after this many seconds. Default: run until Ctrl-C.")
    ap.add_argument("--print-every", type=int, default=200,
                    help="Print progress every N flows (default 200)")
    args = ap.parse_args()

    # Resolve output path
    if args.output is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = _BACKEND_DIR / "data" / "home_capture"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{ts}_{args.label.lower()}.csv"
    else:
        out_path = Path(args.output).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _on_signal)

    # Late imports so missing nfstream / npcap surfaces here, not at parse time
    from app.capture._npcap_setup import ensure_npcap_dll_path, resolve_interface
    ensure_npcap_dll_path()

    try:
        npf = resolve_interface(args.interface)
    except ValueError as e:
        logger.error("Interface resolution failed: %s", e)
        sys.exit(2)

    from nfstream import NFStreamer
    from app.capture.nfstream_plugins import get_netguard_plugins
    from app.capture.flow_adapter import FlowAdapter
    from app.ml.inference import DEFAULT_MODELS_DIR

    adapter = FlowAdapter.from_models_dir(DEFAULT_MODELS_DIR)
    feature_names = adapter.feature_names

    logger.info("Output: %s", out_path)
    logger.info("Capturing on %s (%s)", args.interface, npf)
    logger.info("Label: %s | Feature columns: %d | Flush every: %d flows",
                args.label, len(feature_names), args.flush_every)
    if args.duration:
        logger.info("Will stop after %d seconds", args.duration)
    else:
        logger.info("Will run until Ctrl-C")

    streamer = NFStreamer(
        source=npf,
        statistical_analysis=True,
        udps=get_netguard_plugins(),
        idle_timeout=10,
        active_timeout=args.duration or 1800,
    )

    # CSV header: identity + features + label
    id_cols = [
        "__src_ip", "__src_port", "__dst_ip", "__dst_port",
        "__protocol_num", "__protocol_name", "__timestamp_ms",
        "__duration_ms", "__total_packets", "__total_bytes",
        "__fwd_packets", "__bwd_packets",
        "__syn_count", "__rst_count", "__fin_count",
    ]
    label_col = "__label"
    header = id_cols + feature_names + [label_col]

    file_exists = out_path.exists() and out_path.stat().st_size > 0
    f = open(out_path, "a", newline="", encoding="utf-8", buffering=1)
    writer = csv.writer(f)
    if not file_exists:
        writer.writerow(header)
        f.flush()

    n_flows = 0
    n_written = 0
    batch_rows: list[list] = []
    t0 = time.time()
    deadline = (t0 + args.duration) if args.duration else None
    last_log = t0

    try:
        for flow in streamer:
            n_flows += 1

            try:
                feat_dict = adapter.flow_to_features(flow)
            except Exception as e:
                logger.warning("feature extract failed on flow %d: %s", n_flows, e)
                continue

            # Identity + flow summary
            row_id = [
                getattr(flow, "src_ip", "0.0.0.0"),
                int(getattr(flow, "src_port", 0)),
                getattr(flow, "dst_ip", "0.0.0.0"),
                int(getattr(flow, "dst_port", 0)),
                int(getattr(flow, "protocol", 0)),
                _protocol_name(int(getattr(flow, "protocol", 0))),
                int(getattr(flow, "bidirectional_last_seen_ms",
                            int(time.time() * 1000))),
                float(getattr(flow, "bidirectional_duration_ms", 0.0)),
                int(getattr(flow, "bidirectional_packets", 0)),
                int(getattr(flow, "bidirectional_bytes", 0)),
                int(getattr(flow, "src2dst_packets", 0)),
                int(getattr(flow, "dst2src_packets", 0)),
                int(feat_dict.get("SYN Flag Count", 0)),
                int(feat_dict.get("RST Flag Count", 0)),
                int(feat_dict.get("FIN Flag Count", 0)),
            ]
            row_feat = [feat_dict.get(c, "") for c in feature_names]
            row = row_id + row_feat + [args.label]
            batch_rows.append(row)

            if len(batch_rows) >= args.flush_every:
                writer.writerows(batch_rows)
                f.flush()
                os.fsync(f.fileno())
                n_written += len(batch_rows)
                batch_rows.clear()

            now = time.time()
            if (n_flows % args.print_every == 0) or (now - last_log >= 30.0):
                elapsed = now - t0
                fps = n_flows / max(elapsed, 1e-6)
                bytes_on_disk = out_path.stat().st_size if out_path.exists() else 0
                logger.info(
                    "flows=%-7d written=%-7d %.1f fps  elapsed=%-7.0fs  file=%.1f MB",
                    n_flows, n_written, fps, elapsed, bytes_on_disk / (1024 * 1024),
                )
                last_log = now

            if _stop:
                logger.info("Stop requested")
                break
            if deadline and now >= deadline:
                logger.info("Duration elapsed")
                break

    except Exception as e:
        logger.error("Capture loop exception: %s", e, exc_info=True)
    finally:
        if batch_rows:
            writer.writerows(batch_rows)
            n_written += len(batch_rows)
            batch_rows.clear()
        try:
            f.flush()
            os.fsync(f.fileno())
        except Exception:
            pass
        f.close()

        elapsed = time.time() - t0
        bytes_on_disk = out_path.stat().st_size if out_path.exists() else 0
        logger.info("=" * 64)
        logger.info("Collection done.")
        logger.info("  Output:        %s", out_path)
        logger.info("  Total flows:   %d", n_flows)
        logger.info("  Rows written:  %d", n_written)
        logger.info("  Duration:      %.0f s (%.1f minutes)", elapsed, elapsed / 60)
        logger.info("  File size:     %.1f MB", bytes_on_disk / (1024 * 1024))
        logger.info("  Avg flow rate: %.1f flows/sec", n_flows / max(elapsed, 1e-6))


_PROTO = {
    1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH",
    58: "ICMPv6", 89: "OSPF", 132: "SCTP",
}


def _protocol_name(num: int) -> str:
    return _PROTO.get(num, str(num))


if __name__ == "__main__":
    main()
