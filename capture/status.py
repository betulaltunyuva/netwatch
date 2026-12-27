"""Paket yakalamanın sağlık durumu ve canlı panelin özeti."""

from time import time
from typing import Any

from capture.state import MonitorState
from logger import get_logger

# Günlük kayıtları eskisi gibi "netwatch.sniffer" adıyla görünür.
logger = get_logger("sniffer")


class MonitorStatus(MonitorState):
    """Yakalamanın durumunu denetler ve özetler."""

    def is_capture_thread_alive(self) -> bool:
        """
        Paket yakalama thread'inin hâlâ
        çalışıp çalışmadığını kontrol eder.
        """

        if self.sniffer is None:
            return False

        capture_thread = getattr(self.sniffer, "thread", None)

        return capture_thread is not None and capture_thread.is_alive()

    def check_capture_health(self) -> None:
        """
        Yakalama sonradan beklenmedik şekilde
        durduysa durumu ve hata mesajını günceller.
        """

        if not self.running or self.is_capture_thread_alive():
            return

        self.running = False

        error = getattr(self.sniffer, "exception", None)

        self.capture_error = "Packet capture stopped unexpectedly" + (
            f": {error}" if error else "."
        )

        logger.error(self.capture_error)

    def get_health(self) -> dict[str, Any]:
        """Paket yakalamanın ve kayıtların durumunu döndürür."""

        self.check_capture_health()

        with self.lock:
            pending_records = (
                len(self.pending_packets)
                + len(self.pending_alerts)
                + len(self.pending_devices)
                + len(self.pending_domains)
                + len(self.pending_hostnames)
            )
            total_packets = self.total_packets

        if self.sample_mode:
            mode = "sample"
        elif self.running:
            mode = "live"
        else:
            mode = "unavailable"

        seconds_since_last_packet = (
            round(time() - self.last_packet_time, 1)
            if self.last_packet_time is not None
            else None
        )

        return {
            "mode": mode,
            "interface": self.interface or "default",
            "error": self.capture_error,
            "total_packets": total_packets,
            "skipped_packets": self.skipped_packets,
            "seconds_since_last_packet": seconds_since_last_packet,
            "pending_records": pending_records,
            "dropped_records": self.dropped_records,
            "database_error": self.database_error,
            "detector_error": self.detector_error,
            "device_error": self.device_error,
        }

    def get_summary(self) -> dict[str, Any]:
        """Canlı dashboard verilerini oluşturur."""

        self.check_capture_health()

        with self.lock:
            total_packets = self.total_packets

            tcp_packets = self.tcp_packets

            udp_packets = self.udp_packets

            icmp_packets = self.icmp_packets

            top_sources = [
                {"ip": ip, "packets": count}
                for ip, count in self.source_counter.most_common(5)
            ]

            top_ports = [
                {"port": port, "packets": count}
                for port, count in self.port_counter.most_common(5)
            ]

            recent_packets = list(self.recent_packets)

            recent_domains = list(self.recent_domains)

            security_alerts = list(self.security_alerts)

            last_updated = self.last_updated.strftime("%Y-%m-%d %H:%M:%S")

        alert_messages = []

        if self.capture_error:
            alert_messages.append(self.capture_error)

        if self.database_error:
            alert_messages.append(f"Database error: {self.database_error}")

        if self.detector_error:
            alert_messages.append(f"Detector error: {self.detector_error}")

        if self.dropped_records:
            alert_messages.append(
                f"{self.dropped_records} records were dropped "
                "because the database could not be written."
            )

        if self.device_error:
            alert_messages.append(f"Device tracking error: {self.device_error}")

        if self.skipped_packets:
            alert_messages.append(
                f"{self.skipped_packets} packets could not "
                "be processed and were skipped. "
                "See logs/netwatch.log for details."
            )

        for alert in security_alerts:
            alert_messages.append(f"[{alert['severity']}] {alert['message']}")

        if total_packets == 0 and not self.capture_error:
            alert_messages.append("Waiting for network packets.")

        elif total_packets > 0 and not alert_messages:
            alert_messages.append("No suspicious activity detected.")

        if self.sample_mode:
            data_mode = "sample"

        elif self.running:
            data_mode = "live"

        else:
            data_mode = "unavailable"

        return {
            "total_packets": total_packets,
            "tcp_packets": tcp_packets,
            "udp_packets": udp_packets,
            "icmp_packets": icmp_packets,
            "skipped_packets": self.skipped_packets,
            "alerts": alert_messages,
            "top_sources": top_sources,
            "top_ports": top_ports,
            "recent_packets": recent_packets,
            "recent_domains": recent_domains,
            "last_updated": last_updated,
            "data_mode": data_mode,
            "interface": (self.interface or "default"),
        }
