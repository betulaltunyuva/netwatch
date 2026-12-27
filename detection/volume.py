"""Yoğun trafik kuralları: SYN ve ICMP flood, yoğun DNS, olağandışı trafik."""

from detection.base import Alert, DetectorBase
from detection.helpers import describe_target, is_local_unicast


class VolumeRules(DetectorBase):
    """Bir kaynaktan veya bir hedefe gelen aşırı trafik."""

    def detect_syn_flood(
        self,
        source_ip: str,
        tcp_flags: str,
        current_time: float,
        destination_ip: str | None = None,
        destination_port: int | None = None,
    ) -> Alert | None:
        """
        Bir IP adresinden aynı servise kısa sürede çok fazla
        SYN paketi gelip gelmediğini kontrol eder.
        """

        is_syn_packet = "S" in tcp_flags and "A" not in tcp_flags

        if not is_syn_packet:
            return None

        syn_events = self.syn_packets[(source_ip, destination_ip, destination_port)]

        syn_events.append(current_time)

        self.remove_old_times(syn_events, current_time, self.SYN_FLOOD_WINDOW)

        if len(syn_events) >= self.SYN_FLOOD_PACKET_LIMIT:
            if self.can_create_alert("SYN_FLOOD", source_ip, current_time):
                return self.create_alert(
                    alert_type="SYN_FLOOD",
                    severity="CRITICAL",
                    message=(
                        "Possible SYN Flood detected from "
                        f"{source_ip}. "
                        f"{len(syn_events)} SYN packets "
                        f"{describe_target(destination_ip, destination_port)}"
                        f"were observed within "
                        f"{self.SYN_FLOOD_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

        return None

    def detect_spoofed_syn_flood(
        self,
        source_ip: str,
        tcp_flags: str,
        current_time: float,
        destination_ip: str | None,
        destination_port: int | None,
    ) -> Alert | None:
        """
        Aynı servise kısa sürede çok sayıda farklı adresten
        SYN paketi gelip gelmediğini kontrol eder.

        Kaynak adresler sahte olabileceği için uyarının
        kaynak IP alanı boş bırakılır; hedef mesajda yazar.
        """

        is_syn_packet = "S" in tcp_flags and "A" not in tcp_flags

        if not is_syn_packet or destination_ip is None:
            return None

        target_events = self.syn_targets[(destination_ip, destination_port)]

        target_events.append((current_time, source_ip))

        self.remove_old_port_attempts(
            target_events, current_time, self.SYN_FLOOD_WINDOW
        )

        if len(target_events) < self.SYN_FLOOD_PACKET_LIMIT:
            return None

        sources = {source for _, source in target_events}

        if len(sources) < self.SYN_FLOOD_MIN_SOURCES:
            return None

        target = describe_target(destination_ip, destination_port).strip()

        if not self.can_create_alert("SYN_FLOOD", target, current_time):
            return None

        return self.create_alert(
            alert_type="SYN_FLOOD",
            severity="CRITICAL",
            message=(
                f"Possible SYN Flood {target}. "
                f"{len(target_events)} SYN packets from {len(sources)} "
                f"different addresses were observed within "
                f"{self.SYN_FLOOD_WINDOW} seconds. "
                "The source addresses may be spoofed."
            ),
            source_ip=None,
        )

    def detect_icmp_flood(
        self,
        source_ip: str,
        current_time: float,
        icmp_response: bool = False,
        destination_ip: str | None = None,
    ) -> Alert | None:
        """
        Bir IP adresinden aynı cihaza kısa sürede çok fazla
        ICMP paketi gönderilip gönderilmediğini kontrol eder.

        Ping cevapları ve hata mesajları sayılmaz; aksi
        halde saldırıya cevap veren cihaz da saldırgan
        gibi görünür.
        """

        if icmp_response:
            return None

        icmp_events = self.icmp_packets[(source_ip, destination_ip)]

        icmp_events.append(current_time)

        self.remove_old_times(icmp_events, current_time, self.ICMP_FLOOD_WINDOW)

        if len(icmp_events) >= self.ICMP_FLOOD_PACKET_LIMIT:
            if self.can_create_alert("ICMP_FLOOD", source_ip, current_time):
                return self.create_alert(
                    alert_type="ICMP_FLOOD",
                    severity="HIGH",
                    message=(
                        "Possible ICMP Flood detected from "
                        f"{source_ip}. "
                        f"{len(icmp_events)} ICMP packets "
                        f"{describe_target(destination_ip)}were observed within "
                        f"{self.ICMP_FLOOD_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

        return None

    def detect_dns_traffic(
        self, source_ip: str, destination_port: int | None, current_time: float
    ) -> Alert | None:
        """
        Bir IP adresinin kısa sürede çok fazla
        DNS paketi gönderip göndermediğini kontrol eder.
        """

        if destination_port != 53:
            return None

        dns_events = self.dns_packets[source_ip]

        dns_events.append(current_time)

        self.remove_old_times(dns_events, current_time, self.DNS_TRAFFIC_WINDOW)

        if len(dns_events) >= self.DNS_PACKET_LIMIT:
            if self.can_create_alert("HIGH_DNS_TRAFFIC", source_ip, current_time):
                return self.create_alert(
                    alert_type="HIGH_DNS_TRAFFIC",
                    severity="MEDIUM",
                    message=(
                        "Unusually high DNS traffic detected from "
                        f"{source_ip}. "
                        f"{len(dns_events)} DNS packets "
                        f"were observed within "
                        f"{self.DNS_TRAFFIC_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

        return None

    def detect_traffic_anomaly(
        self, source_ip: str, current_time: float
    ) -> Alert | None:
        """
        Yerel bir cihaz bir dakikada alışılmışın çok üstünde
        paket gönderiyor mu? Cihazın öğrenilmiş trafiğine bakar.
        """

        if not is_local_unicast(source_ip):
            return None

        # Ayarlar sayfası eşikleri dedektörde değiştirir.
        self.baseline.learning_minutes = self.ANOMALY_LEARNING_MINUTES
        self.baseline.multiplier = self.ANOMALY_MULTIPLIER
        self.baseline.minimum_packets = self.ANOMALY_MIN_PACKETS

        anomaly = self.baseline.add_packet(source_ip, current_time)

        if anomaly is None:
            return None

        if not self.can_create_alert("TRAFFIC_ANOMALY", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="TRAFFIC_ANOMALY",
            severity="MEDIUM",
            message=(
                f"Unusual traffic volume from {source_ip}. "
                f"{anomaly.packets:,} packets were sent within a minute and "
                f"only {anomaly.received_packets:,} were received; "
                f"this device usually sends about "
                f"{anomaly.usual_packets:,.0f} packets in an active minute "
                f"(learned over {anomaly.learned_minutes:,} minutes)."
            ),
            source_ip=source_ip,
        )
