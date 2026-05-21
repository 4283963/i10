import os
import ctypes
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Callable
from collections import defaultdict
from enum import Enum
import logging

logger = logging.getLogger(__name__)


class BPFMode(Enum):
    BCC = "bcc"
    LIBBPF = "libbpf"
    AUTO = "auto"


def int_to_ip(ip_int: int) -> str:
    return socket.inet_ntoa(struct.pack("<I", ip_int))


def ip_to_int(ip_str: str) -> int:
    return struct.unpack("<I", socket.inet_aton(ip_str))[0]


@dataclass
class ConnectionStats:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    netns: int
    packets: int = 0
    bytes: int = 0
    retransmits: int = 0
    total_latency_us: int = 0
    min_latency_us: int = 0
    max_latency_us: int = 0
    state: int = 0
    first_seen: float = 0
    last_seen: float = 0

    @property
    def avg_latency_us(self) -> float:
        if self.packets > 0 and self.total_latency_us > 0:
            return self.total_latency_us / max(1, self.packets)
        return 0.0

    @property
    def loss_rate(self) -> float:
        if self.packets > 0:
            return self.retransmits / max(1, self.packets)
        return 0.0

    @property
    def throughput_bps(self) -> float:
        duration = self.last_seen - self.first_seen
        if duration > 0:
            return (self.bytes * 8) / duration
        return 0.0

    @property
    def state_name(self) -> str:
        states = {
            1: "ESTABLISHED",
            2: "SYN_SENT",
            3: "SYN_RECV",
            4: "FIN_WAIT1",
            5: "FIN_WAIT2",
            6: "TIME_WAIT",
            7: "CLOSE",
            8: "CLOSE_WAIT",
            9: "LAST_ACK",
            10: "LISTEN",
            11: "CLOSING",
        }
        return states.get(self.state, f"UNKNOWN({self.state})")

    @property
    def key(self) -> Tuple[str, str, int, int, int]:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.netns)


@dataclass
class PacketEvent:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    netns: int
    latency_us: int
    bytes: int
    is_retransmit: bool
    timestamp: float = field(default_factory=time.time)


class BPFProbeManager:
    def __init__(self, mode: BPFMode = BPFMode.AUTO,
                 archive_callback: Optional[Callable[[PacketEvent], None]] = None):
        self._mode = mode
        self._detected_mode: Optional[BPFMode] = None
        self._bpf = None
        self._libbpf_obj = None
        self._links: List = []
        self._rb = None
        self._running = False
        self._poll_thread: Optional[threading.Thread] = None
        self._event_callback: Optional[Callable[[PacketEvent], None]] = None
        self._archive_callback: Optional[Callable[[PacketEvent], None]] = archive_callback
        self._connections: Dict[Tuple[str, str, int, int, int], ConnectionStats] = {}
        self._recent_events: List[PacketEvent] = []
        self._max_events = 10000
        self._lock = threading.Lock()

    def set_archive_callback(self, callback: Optional[Callable[[PacketEvent], None]]) -> None:
        self._archive_callback = callback

    def _detect_bpf_mode(self) -> BPFMode:
        if self._mode != BPFMode.AUTO:
            return self._mode

        try:
            from bcc import BPF
            logger.info("BCC detected, using BCC mode")
            return BPFMode.BCC
        except ImportError:
            pass

        try:
            import libbpf
            logger.info("libbpf detected, using libbpf CO-RE mode")
            return BPFMode.LIBBPF
        except ImportError:
            pass

        logger.error("Neither BCC nor libbpf found")
        raise RuntimeError("No BPF backend found. Please install either BCC or libbpf.")

    def _compile_bpf_object(self) -> Optional[object]:
        try:
            import libbpf
            from libbpf import BPFObject, BPFProgram

            bpf_src_path = os.path.join(os.path.dirname(__file__), "tracer.bpf.c")
            if not os.path.exists(bpf_src_path):
                logger.error(f"BPF source file not found: {bpf_src_path}")
                return None

            obj = BPFObject(bpf_src_path)
            obj.load()
            logger.info("libbpf BPF object compiled and loaded successfully")
            return obj
        except Exception as e:
            logger.error(f"Failed to compile/load libbpf BPF object: {e}")
            return None

    def _attach_libbpf_probes(self, obj: object) -> bool:
        try:
            import libbpf

            links = []

            try:
                prog = obj.programs["trace_tcp_probe"]
                link = prog.attach_kprobe(event="tcp_probe")
                links.append(link)
                logger.info("Attached libbpf kprobe to tcp_probe")
            except Exception as e:
                logger.warning(f"Failed to attach tcp_probe: {e}")
                try:
                    prog = obj.programs["trace_tcp_probe"]
                    link = prog.attach_kprobe(event="tcp_sendmsg")
                    links.append(link)
                    logger.info("Fallback: Attached libbpf kprobe to tcp_sendmsg")
                except Exception as e2:
                    logger.error(f"Failed to attach fallback probe: {e2}")
                    return False

            try:
                prog = obj.programs["trace_tcp_set_state"]
                link = prog.attach_kprobe(event="tcp_set_state")
                links.append(link)
                logger.info("Attached libbpf kprobe to tcp_set_state")
            except Exception as e:
                logger.warning(f"Failed to attach tcp_set_state: {e}")

            try:
                prog = obj.programs["trace_tcp_retransmit_skb"]
                link = prog.attach_kprobe(event="tcp_retransmit_skb")
                links.append(link)
                logger.info("Attached libbpf kprobe to tcp_retransmit_skb")
            except Exception as e:
                logger.warning(f"Failed to attach tcp_retransmit_skb: {e}")

            self._links = links
            return True
        except Exception as e:
            logger.error(f"Failed to attach libbpf probes: {e}")
            return False

    def _setup_libbpf_ringbuf(self, obj: object) -> bool:
        try:
            import libbpf
            from libbpf import RingBuffer

            rb_map = obj.maps["packet_events"]
            self._rb = RingBuffer(rb_map, self._handle_libbpf_event)
            logger.info("libbpf ring buffer setup successfully")
            return True
        except Exception as e:
            logger.error(f"Failed to setup libbpf ring buffer: {e}")
            return False

    def _handle_libbpf_event(self, ctx, data, size):
        self._handle_event(0, data, size)

    def load_bpf_program(self) -> bool:
        try:
            self._detected_mode = self._detect_bpf_mode()
        except RuntimeError as e:
            logger.error(str(e))
            return False

        if self._detected_mode == BPFMode.BCC:
            return self._load_bcc_program()
        elif self._detected_mode == BPFMode.LIBBPF:
            return self._load_libbpf_program()
        else:
            return False

    def _load_bcc_program(self) -> bool:
        try:
            from bcc import BPF

            bpf_src_path = os.path.join(os.path.dirname(__file__), "ebpf_probe.c")
            with open(bpf_src_path, "r") as f:
                bpf_source = f.read()

            self._bpf = BPF(text=bpf_source)

            try:
                self._bpf.attach_kprobe(event="tcp_probe", fn_name="trace_tcp_probe")
                logger.info("Attached BCC kprobe to tcp_probe")
            except Exception as e:
                logger.warning(f"Failed to attach tcp_probe: {e}")
                try:
                    self._bpf.attach_kprobe(event="tcp_sendmsg", fn_name="trace_tcp_probe")
                    logger.info("Fallback: Attached BCC kprobe to tcp_sendmsg")
                except Exception as e2:
                    logger.error(f"Failed to attach fallback probe: {e2}")
                    return False

            try:
                self._bpf.attach_kprobe(event="tcp_set_state", fn_name="trace_tcp_set_state")
                logger.info("Attached BCC kprobe to tcp_set_state")
            except Exception as e:
                logger.warning(f"Failed to attach tcp_set_state: {e}")

            try:
                self._bpf.attach_kprobe(event="tcp_retransmit_skb", fn_name="trace_tcp_retransmit_skb")
                logger.info("Attached BCC kprobe to tcp_retransmit_skb")
            except Exception as e:
                logger.warning(f"Failed to attach tcp_retransmit_skb: {e}")

            self._bpf["packet_events"].open_perf_buffer(self._handle_event)
            logger.info("BCC eBPF program loaded and probes attached successfully")
            return True

        except Exception as e:
            logger.error(f"Failed to load BCC BPF program: {e}")
            self._bpf = None
            return False

    def _load_libbpf_program(self) -> bool:
        self._libbpf_obj = self._compile_bpf_object()
        if not self._libbpf_obj:
            return False

        if not self._attach_libbpf_probes(self._libbpf_obj):
            self._cleanup_libbpf()
            return False

        if not self._setup_libbpf_ringbuf(self._libbpf_obj):
            self._cleanup_libbpf()
            return False

        logger.info("libbpf CO-RE eBPF program loaded and probes attached successfully")
        return True

    def _handle_event(self, cpu, data, size):
        try:
            class PacketEventStruct(ctypes.Structure):
                _fields_ = [
                    ("saddr", ctypes.c_uint32),
                    ("daddr", ctypes.c_uint32),
                    ("sport", ctypes.c_uint16),
                    ("dport", ctypes.c_uint16),
                    ("netns", ctypes.c_uint32),
                    ("latency_us", ctypes.c_uint64),
                    ("bytes", ctypes.c_uint64),
                    ("is_retransmit", ctypes.c_uint8),
                ]

            event = ctypes.cast(data, ctypes.POINTER(PacketEventStruct)).contents

            pkt_event = PacketEvent(
                src_ip=int_to_ip(event.saddr),
                dst_ip=int_to_ip(event.daddr),
                src_port=event.sport,
                dst_port=event.dport,
                netns=event.netns,
                latency_us=event.latency_us,
                bytes=event.bytes,
                is_retransmit=bool(event.is_retransmit),
            )

            with self._lock:
                key = (
                    pkt_event.src_ip,
                    pkt_event.dst_ip,
                    pkt_event.src_port,
                    pkt_event.dst_port,
                    pkt_event.netns,
                )

                if key not in self._connections:
                    self._connections[key] = ConnectionStats(
                        src_ip=pkt_event.src_ip,
                        dst_ip=pkt_event.dst_ip,
                        src_port=pkt_event.src_port,
                        dst_port=pkt_event.dst_port,
                        netns=pkt_event.netns,
                        first_seen=time.time(),
                    )

                conn = self._connections[key]
                conn.packets += 1
                conn.bytes += pkt_event.bytes
                conn.last_seen = time.time()

                if pkt_event.latency_us > 0:
                    conn.total_latency_us += pkt_event.latency_us
                    if conn.min_latency_us == 0 or pkt_event.latency_us < conn.min_latency_us:
                        conn.min_latency_us = pkt_event.latency_us
                    if pkt_event.latency_us > conn.max_latency_us:
                        conn.max_latency_us = pkt_event.latency_us

                if pkt_event.is_retransmit:
                    conn.retransmits += 1

                self._recent_events.append(pkt_event)
                if len(self._recent_events) > self._max_events:
                    self._recent_events = self._recent_events[-self._max_events:]

            if self._event_callback:
                self._event_callback(pkt_event)

            if self._archive_callback:
                self._archive_callback(pkt_event)

        except Exception as e:
            logger.debug(f"Error handling event: {e}")

    def start_polling(self, callback: Optional[Callable[[PacketEvent], None]] = None) -> bool:
        if self._running:
            return True

        if not self._bpf and not self._libbpf_obj:
            if not self.load_bpf_program():
                return False

        self._event_callback = callback
        self._running = True

        def poll_loop():
            while self._running:
                try:
                    if self._detected_mode == BPFMode.BCC and self._bpf:
                        self._bpf.perf_buffer_poll(timeout=100)
                    elif self._detected_mode == BPFMode.LIBBPF and self._rb:
                        self._rb.consume(timeout=100)
                    else:
                        time.sleep(0.1)
                except Exception as e:
                    logger.debug(f"Poll error: {e}")
                    time.sleep(0.1)

        self._poll_thread = threading.Thread(target=poll_loop, daemon=True)
        self._poll_thread.start()
        logger.info(f"Started eBPF polling thread in {self._detected_mode.value} mode")
        return True

    def stop_polling(self) -> None:
        self._running = False
        if self._poll_thread:
            self._poll_thread.join(timeout=2.0)
            self._poll_thread = None
        logger.info("Stopped eBPF polling")

    def _cleanup_libbpf(self) -> None:
        for link in self._links:
            try:
                link.detach()
            except:
                pass
        self._links.clear()

        if self._rb:
            try:
                self._rb.cleanup()
            except:
                pass
            self._rb = None

        if self._libbpf_obj:
            try:
                self._libbpf_obj.close()
            except:
                pass
            self._libbpf_obj = None

    def get_all_connections(self) -> List[ConnectionStats]:
        with self._lock:
            return list(self._connections.values())

    def get_connections_by_ip(self, ip: str) -> List[ConnectionStats]:
        with self._lock:
            return [
                conn for conn in self._connections.values()
                if conn.src_ip == ip or conn.dst_ip == ip
            ]

    def get_connections_between(self, src_ip: str, dst_ip: str) -> List[ConnectionStats]:
        with self._lock:
            return [
                conn for conn in self._connections.values()
                if (conn.src_ip == src_ip and conn.dst_ip == dst_ip) or
                   (conn.src_ip == dst_ip and conn.dst_ip == src_ip)
            ]

    def get_recent_events(self, limit: int = 100) -> List[PacketEvent]:
        with self._lock:
            return self._recent_events[-limit:]

    def clear_stats(self) -> None:
        with self._lock:
            self._connections.clear()
            self._recent_events.clear()

    def is_running(self) -> bool:
        return self._running

    def get_mode(self) -> Optional[BPFMode]:
        return self._detected_mode

    def close(self) -> None:
        self.stop_polling()

        if self._bpf:
            try:
                self._bpf.cleanup()
            except:
                pass
            self._bpf = None

        self._cleanup_libbpf()

        self._connections.clear()
        self._recent_events.clear()
        logger.info("BPFProbeManager closed, all resources cleaned up")
