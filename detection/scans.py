"""Tarama kuralları: TCP ve UDP port taraması, ağ taraması ve yavaş türleri."""

from detection.base import Alert, DetectorBase
from detection.helpers import describe_duration, describe_target, is_local_unicast


class ScanRules(DetectorBase):
    """Port ve ağ taramaları."""

    def detect_port_scan(
        self,
        source_ip: str,
        destination_port: int | None,
        tcp_flags: str,
        current_time: float,
        destination_ip: str | None = None,
    ) -> Alert | None:
        """
        Bir IP adresinin kısa sürede aynı cihazın çok sayıda
        farklı portuna SYN paketi gönderip göndermediğini kontrol eder.
        """

        if destination_port is None:
            return None

        # Yalnızca SYN içeren ancak ACK içermeyen
        # TCP paketlerini kontrol eder.
        is_syn_packet = "S" in tcp_flags and "A" not in tcp_flags

        if not is_syn_packet:
            return None

        attempts = self.port_attempts[(source_ip, destination_ip)]

        attempts.append((current_time, destination_port))

        self.remove_old_port_attempts(attempts, current_time, self.PORT_SCAN_WINDOW)

        unique_ports = {port for _, port in attempts}
        pair = (source_ip, destination_ip)

        if len(unique_ports) >= self.PORT_SCAN_PORT_LIMIT:
            # Hızlı tarama zaten bulundu; yavaş kontrol aynı
            # taramayı ikinci kez saymaz.
            self.slow_port_attempts.pop(pair, None)

            if self.can_create_alert("PORT_SCAN", source_ip, current_time):
                return self.create_alert(
                    alert_type="PORT_SCAN",
                    severity="HIGH",
                    message=(
                        "Possible port scan detected from "
                        f"{source_ip}. "
                        f"{len(unique_ports)} different ports "
                        f"{describe_target(destination_ip)}were targeted within "
                        f"{self.PORT_SCAN_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

            return None

        return self.detect_slow_port_scan(
            source_ip, destination_ip, destination_port, current_time
        )

    def detect_slow_port_scan(
        self,
        source_ip: str,
        destination_ip: str | None,
        destination_port: int,
        current_time: float,
    ) -> Alert | None:
        """
        Kısa pencereye sığmayan yavaş port taramasını bulur
        (ör. nmap -T1: 15 saniyede bir port).
        """

        pair = (source_ip, destination_ip)
        ports = self.slow_port_attempts.setdefault(pair, {})
        ports[destination_port] = current_time

        if len(ports) < self.SLOW_SCAN_PORT_LIMIT:
            return None

        minimum_time = current_time - self.SLOW_SCAN_WINDOW

        for port in [port for port, seen in ports.items() if seen < minimum_time]:
            del ports[port]

        if len(ports) < self.SLOW_SCAN_PORT_LIMIT:
            return None

        # Sayaç sıfırlanır; tarama sürdükçe her 30 saniyede bir
        # yeni uyarı yerine yeni bir 30 portta bir uyarı verilir.
        count = len(ports)
        first_attempt = min(ports.values())
        del self.slow_port_attempts[pair]

        if not self.can_create_alert("PORT_SCAN", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="PORT_SCAN",
            severity="MEDIUM",
            message=(
                f"Possible slow port scan detected from {source_ip}. "
                f"{count} different ports {describe_target(destination_ip)}"
                f"were targeted within {describe_duration(current_time - first_attempt)}, "
                "too slowly for the normal port scan rule."
            ),
            source_ip=source_ip,
        )

    def detect_udp_scan(
        self,
        source_ip: str,
        destination_ip: str | None,
        destination_port: int | None,
        current_time: float,
    ) -> Alert | None:
        """
        Bir IP adresinin aynı cihazın çok sayıda farklı
        UDP servis portuna paket gönderip göndermediğini
        kontrol eder.
        """

        if (
            destination_ip is None
            or destination_port is None
            or not 1 <= destination_port <= self.UDP_SCAN_MAX_PORT
        ):
            return None

        attempts = self.udp_attempts[(source_ip, destination_ip)]

        attempts.append((current_time, destination_port))

        self.remove_old_port_attempts(attempts, current_time, self.UDP_SCAN_WINDOW)

        unique_ports = {port for _, port in attempts}

        if len(unique_ports) < self.UDP_SCAN_PORT_LIMIT:
            return None

        if not self.can_create_alert("UDP_SCAN", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="UDP_SCAN",
            severity="HIGH",
            message=(
                f"Possible UDP port scan detected from {source_ip}. "
                f"{len(unique_ports)} different UDP service ports on "
                f"{destination_ip} were targeted within "
                f"{self.UDP_SCAN_WINDOW} seconds."
            ),
            source_ip=source_ip,
        )

    def detect_network_sweep(
        self,
        source_ip: str,
        destination_ip: str | None,
        probe_type: str,
        current_time: float,
    ) -> Alert | None:
        """
        Bir kaynağın kısa sürede çok sayıda farklı yerel cihazı
        yoklayıp yoklamadığını kontrol eder (ör. nmap -sn, fping
        veya bir solucanın SMB portunu bütün ağda denemesi).

        Port taraması tek cihazın çok portuna, ağ taraması ise
        çok cihazın az sayıda portuna bakar.
        """

        if destination_ip is None or destination_ip == source_ip:
            return None

        if not is_local_unicast(destination_ip):
            return None

        probes = self.sweep_probes[source_ip]

        probes.append((current_time, destination_ip, probe_type))

        minimum_time = current_time - self.SWEEP_WINDOW

        while probes and probes[0][0] < minimum_time:
            probes.popleft()

        hosts = {host for _, host, _ in probes}

        if len(hosts) < self.SWEEP_HOST_LIMIT:
            return self.detect_slow_sweep(source_ip, destination_ip, current_time)

        # Hızlı tarama zaten bulundu; yavaş kontrol aynı
        # taramayı ikinci kez saymaz.
        self.slow_sweep_probes.pop(source_ip, None)

        if not self.can_create_alert("NETWORK_SWEEP", source_ip, current_time):
            return None

        probe_types = ", ".join(sorted({kind for _, _, kind in probes}))

        return self.create_alert(
            alert_type="NETWORK_SWEEP",
            severity="HIGH",
            message=(
                f"Possible network sweep detected from {source_ip}. "
                f"{len(hosts)} different local devices were probed "
                f"({probe_types}) within {self.SWEEP_WINDOW} seconds."
            ),
            source_ip=source_ip,
        )

    def detect_slow_sweep(
        self, source_ip: str, destination_ip: str, current_time: float
    ) -> Alert | None:
        """
        Kısa pencereye sığmayan yavaş ağ taramasını bulur. Yalnızca
        yoklandıktan sonra hiç paket göndermeyen (cevap vermeyen)
        adresler sayılır.
        """

        probes = self.slow_sweep_probes.setdefault(source_ip, {})
        probes[destination_ip] = current_time

        if len(probes) < self.SLOW_SWEEP_HOST_LIMIT:
            return None

        minimum_time = current_time - self.SLOW_SWEEP_WINDOW

        for host in [host for host, seen in probes.items() if seen < minimum_time]:
            del probes[host]

        # Son yoklamanın cevabı henüz gelmemiş olabilir; o adres
        # sayılmaz, cevap gelmezse sonraki yoklamada sayılır.
        unanswered = [
            host
            for host, probed_at in probes.items()
            if probed_at < current_time
            and self.last_heard.get(host, float("-inf")) < probed_at
        ]

        if len(unanswered) < self.SLOW_SWEEP_HOST_LIMIT:
            return None

        first_probe = min(probes[host] for host in unanswered)
        del self.slow_sweep_probes[source_ip]

        if not self.can_create_alert("NETWORK_SWEEP", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="NETWORK_SWEEP",
            severity="MEDIUM",
            message=(
                f"Possible slow network sweep detected from {source_ip}. "
                f"{len(unanswered)} local addresses that did not answer were probed "
                f"within {describe_duration(current_time - first_probe)}, "
                "too slowly for the normal network sweep rule."
            ),
            source_ip=source_ip,
        )
