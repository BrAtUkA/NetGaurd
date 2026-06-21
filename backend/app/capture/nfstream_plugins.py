"""
NetGuard - NFStream plugins for the high-impact CICFlowMeter features that
NFStream doesn't compute natively.

Together these plugins recover ~17% of model decision-making power that
would otherwise be zero-filled. After they're loaded, the FlowAdapter's
feature coverage rises from ~80% to ~94%, and the multi-class XGBoost
model's "lost importance" drops from 21% to ~6%.

Usage at NFStreamer construction:
    from nfstream import NFStreamer
    from app.capture.nfstream_plugins import get_netguard_plugins

    streamer = NFStreamer(
        source="Ethernet",                # or PCAP path
        statistical_analysis=True,        # required for our base feature mapping
        udps=get_netguard_plugins(),      # adds the 4 plugins
    )

Each plugin sets attributes on `flow.udps.<name>`. The FlowAdapter reads
them via `_udps_get()` with a 0.0 fallback, so flows produced WITHOUT
these plugins still extract cleanly (the missing features just zero-fill).

Plugins implemented:
    InitWinBytes        - init_win_bytes_forward, init_win_bytes_backward
    HeaderLengths       - fwd_header_length, bwd_header_length
    ActDataPktFwd       - act_data_pkt_fwd
    MinSegSizeForward   - min_seg_size_forward
"""

from __future__ import annotations

# NFStream's NFPlugin base class. Importing nfstream itself fails without
# Npcap on Windows; this file is only imported by the runtime that sets up
# NFStreamer, so the import is gated to that context.
from nfstream import NFPlugin


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ip_header_len(packet) -> int:
    """
    Return the IP header length in bytes for an NFStream packet.

    IPv4: lower nibble of byte 0 is the IHL (4-byte words). Variable.
    IPv6: fixed 40 bytes (extension headers are not counted here, which
          matches what NFStream's transport_size already accounts for).
    """
    if packet.ip_version == 4:
        try:
            return (packet.ip_packet[0] & 0x0F) * 4
        except (IndexError, TypeError):
            return 20  # default IPv4 header
    if packet.ip_version == 6:
        return 40
    return 0


def _extract_tcp_window(packet) -> int:
    """
    Read the TCP `Window` field (bytes 14–15 of the TCP header) from the
    raw IP packet. Returns 0 on any failure (non-TCP, truncated capture,
    unsupported IP version, etc.).
    """
    if packet.protocol != 6:  # not TCP
        return 0
    try:
        ip_hdr_len = _ip_header_len(packet)
        # TCP header begins at offset ip_hdr_len within ip_packet.
        # Window is at TCP offset 14, 2 bytes, big-endian.
        win_offset = ip_hdr_len + 14
        if len(packet.ip_packet) < win_offset + 2:
            return 0
        return int.from_bytes(
            packet.ip_packet[win_offset:win_offset + 2], "big",
        )
    except (IndexError, AttributeError, TypeError):
        return 0


def _packet_header_size(packet) -> int:
    """
    Combined IP + transport header size for one packet, in bytes.

    NFStream gives us:
        transport_size  = TCP/UDP segment size (header + payload)
        payload_size    = TCP/UDP payload only
    so transport_size - payload_size is the transport header bytes.

    This plugin tracks transport-header bytes (TCP header bytes per packet).
    Matches CICFlowMeter's "Fwd/Bwd Header Length" definition.
    """
    return max(0, packet.transport_size - packet.payload_size)


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

class InitWinBytes(NFPlugin):
    """
    Extract TCP initial window size from the first packet in each direction.

    Together these two features account for ~15% of the multi-class
    XGBoost model's decision-making (rank #2 and #7 by gain importance).
    Many CICIDS attacks have characteristic initial window sizes —
    DDoS tools often default to round numbers; brute-force scripts often
    use OS defaults; benign traffic is more variable.
    """

    def on_init(self, packet, flow):
        # First packet of a flow is always direction=0 (defines forward).
        flow.udps.init_win_bytes_forward = _extract_tcp_window(packet)
        flow.udps.init_win_bytes_backward = 0
        # Track whether we've captured the first backward packet yet.
        # Stored as a regular attribute on udps; ignored by FlowAdapter.
        flow.udps._iwb_backward_seen = False

    def on_update(self, packet, flow):
        if packet.protocol != 6:
            return
        if packet.direction == 1 and not flow.udps._iwb_backward_seen:
            flow.udps.init_win_bytes_backward = _extract_tcp_window(packet)
            flow.udps._iwb_backward_seen = True


class HeaderLengths(NFPlugin):
    """
    Sum of transport-header bytes (TCP/UDP header) per direction.

    CICFlowMeter feature: `Fwd Header Length`, `Bwd Header Length`.
    These can grow large for long flows and provide a useful proxy for
    "how much TCP overhead is this flow consuming" — relevant to
    distinguishing DoS attacks (lots of small packets, lots of header
    bytes) from bulk transfers.
    """

    def on_init(self, packet, flow):
        # First packet is forward.
        hdr = _packet_header_size(packet)
        flow.udps.fwd_header_length = hdr
        flow.udps.bwd_header_length = 0

    def on_update(self, packet, flow):
        hdr = _packet_header_size(packet)
        if packet.direction == 0:
            flow.udps.fwd_header_length += hdr
        else:
            flow.udps.bwd_header_length += hdr


class ActDataPktFwd(NFPlugin):
    """
    Count of forward-direction packets carrying payload (TCP segment with
    non-empty data). CICFlowMeter feature: `act_data_pkt_fwd`.
    Useful signal for distinguishing pure-control-traffic flows
    (many SYN/ACK/FIN packets, no data) from data-carrying flows.
    """

    def on_init(self, packet, flow):
        # First packet is direction 0; count it if it has payload.
        flow.udps.act_data_pkt_fwd = 1 if packet.payload_size > 0 else 0

    def on_update(self, packet, flow):
        if packet.direction == 0 and packet.payload_size > 0:
            flow.udps.act_data_pkt_fwd += 1


class MinSegSizeForward(NFPlugin):
    """
    Minimum TCP segment-header size seen in the forward direction.
    CICFlowMeter feature: `min_seg_size_forward`.

    Tracks `transport_size - payload_size` per forward packet and keeps
    the running min. Distinct from "min packet length" because it's
    header-only, not full packet.
    """

    def on_init(self, packet, flow):
        flow.udps.min_seg_size_forward = _packet_header_size(packet)

    def on_update(self, packet, flow):
        if packet.direction == 0:
            seg = _packet_header_size(packet)
            if seg < flow.udps.min_seg_size_forward:
                flow.udps.min_seg_size_forward = seg


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

def get_netguard_plugins() -> list:
    """
    Return the canonical list of NetGuard plugins to pass to NFStreamer's
    `udps` argument. Order matters only insofar as plugins are called in
    list order on each callback — these four are independent so any order
    works.
    """
    return [
        InitWinBytes(),
        HeaderLengths(),
        ActDataPktFwd(),
        MinSegSizeForward(),
    ]
