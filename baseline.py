"""
Cihaz başına normal trafik profili (öğrenen tespit).

Her yerel cihazın bir dakikada gönderdiği paket sayısı izlenir.
Cihazın paket gönderdiği her dakika ("aktif dakika") bitince
ortalama ve değişkenlik güncellenir. Öğrenme süresi dolduktan
sonra bir cihaz alışılmışın çok üstünde paket gönderirse ve bu
paketlerin çoğuna cevap gelmiyorsa TrafficBaseline.add_packet()
bunu bildirir.

Cevap şartı büyük indirme ve yüklemeleri ayırır: bunlarda iki
yönde de trafik vardır (veri ve onay paketleri). Bir bot ağının
gönderdiği UDP flood gibi tek yönlü trafikte cevap gelmez.

Eşik kurallarından farkı: sabit bir sayı yerine her cihazın kendi
geçmişine bakar. Günde birkaç paket gönderen bir kamera için
dakikada 3.000 paket olağandışıdır; bir bilgisayar için değildir.
"""

from dataclasses import dataclass
from math import sqrt
from typing import Any

# Öğrenmenin en kısa hafızası: ilk dakikalarda düz ortalama
# kullanılır, sonra son ~50 aktif dakika daha ağır basar.
MIN_LEARNING_RATE = 0.02

# Ortalamanın kaç standart sapma üstü olağandışı sayılır.
STANDARD_DEVIATION_LIMIT = 4

# Cihazın bu dakikada aldığı paketler gönderdiklerinin bu
# oranından azsa trafik "çoğunlukla cevapsız" sayılır.
MAX_ANSWERED_SHARE = 0.25

# Bellekte tutulacak en fazla cihaz profili. Sahte yerel
# adreslerle gönderilen paketler belleği dolduramaz.
MAX_PROFILES = 1024


@dataclass
class DeviceProfile:
    """Bir cihazın öğrenilmiş trafiği ve içinde bulunulan dakika."""

    # Aktif dakika başına paket sayısının ortalaması ve varyansı.
    mean: float = 0.0
    variance: float = 0.0

    # Öğrenilen aktif dakika sayısı.
    minutes: int = 0

    # İçinde bulunulan dakika (Unix zamanı // 60), bu dakikada
    # gönderilen ve alınan paket sayıları.
    current_minute: int | None = None
    current_count: int = 0
    current_received: int = 0

    # Olağandışı trafik sürerken her dakika yeniden uyarı
    # verilmez; normal bir dakika görülünce sıfırlanır.
    in_anomaly: bool = False

    # Veritabanına kaydedilmemiş değişiklik var mı?
    changed: bool = False

    def learn(self, value: float, limit: float | None) -> None:
        """Biten bir aktif dakikanın paket sayısını öğrenir."""

        # Olağandışı bir dakika profili bir anda bozmasın diye
        # eşikte kırpılır; kalıcı bir değişim yine de yavaşça öğrenilir.
        if limit is not None:
            value = min(value, limit)

        if self.minutes == 0:
            self.mean = value
            self.variance = 0.0

        else:
            rate = max(1 / (self.minutes + 1), MIN_LEARNING_RATE)
            difference = value - self.mean

            self.mean += rate * difference
            self.variance = (1 - rate) * (self.variance + rate * difference**2)

        self.minutes += 1
        self.changed = True

    @property
    def standard_deviation(self) -> float:
        return sqrt(max(self.variance, 0.0))


@dataclass(frozen=True)
class Anomaly:
    """add_packet() tarafından bildirilen olağandışı trafik."""

    ip_address: str
    packets: int
    received_packets: int
    usual_packets: float
    learned_minutes: int


class TrafficBaseline:
    """Yerel cihazların dakikalık paket sayılarını öğrenir."""

    def __init__(
        self,
        learning_minutes: int = 60,
        multiplier: int = 5,
        minimum_packets: int = 1000,
    ) -> None:
        self.learning_minutes = learning_minutes
        self.multiplier = multiplier
        self.minimum_packets = minimum_packets

        self.profiles: dict[str, DeviceProfile] = {}

    def is_learned(self, profile: DeviceProfile) -> bool:
        return profile.minutes >= self.learning_minutes

    def limit(self, profile: DeviceProfile) -> float:
        """Bu cihaz için bir dakikada olağandışı sayılan paket sayısı."""

        return max(
            profile.mean + STANDARD_DEVIATION_LIMIT * profile.standard_deviation,
            profile.mean * self.multiplier,
            self.minimum_packets,
        )

    def add_packet(self, ip_address: str, current_time: float) -> Anomaly | None:
        """
        Cihazın gönderdiği bir paketi sayar.

        Cihaz öğrenilmişse, bu dakikadaki paket sayısı sınırı yeni
        aştıysa ve paketlerin çoğuna cevap gelmediyse Anomaly döndürür.
        """

        profile = self.profiles.get(ip_address)

        if profile is None:
            profile = self.add_profile(ip_address)

        self.move_to_minute(profile, current_time)

        profile.current_count += 1

        if profile.in_anomaly or not self.is_learned(profile):
            return None

        if profile.current_count < self.limit(profile):
            return None

        if profile.current_received >= profile.current_count * MAX_ANSWERED_SHARE:
            return None

        profile.in_anomaly = True

        return Anomaly(
            ip_address=ip_address,
            packets=profile.current_count,
            received_packets=profile.current_received,
            usual_packets=profile.mean,
            learned_minutes=profile.minutes,
        )

    def add_received(self, ip_address: str, current_time: float) -> None:
        """Profili olan bir cihazın aldığı paketi sayar."""

        profile = self.profiles.get(ip_address)

        if profile is None:
            return

        self.move_to_minute(profile, current_time)

        profile.current_received += 1

    def move_to_minute(self, profile: DeviceProfile, current_time: float) -> None:
        """Yeni bir dakikaya geçildiyse biten dakikayı öğrenir."""

        minute = int(current_time // 60)

        if profile.current_minute == minute:
            return

        # Paket kayıtlı trafikte geriye giderse (oynatma) eski
        # dakika yeniden açılmaz; sayaç bu dakikaya eklenir.
        if profile.current_minute is not None and minute < profile.current_minute:
            return

        self.finish_minute(profile)

        # Cihaz en az bir dakika sessiz kaldıysa önceki
        # olağandışı trafik bitmiş sayılır.
        if profile.current_minute is not None and minute > profile.current_minute + 1:
            profile.in_anomaly = False

        profile.current_minute = minute
        profile.current_count = 0
        profile.current_received = 0

    def finish_minute(self, profile: DeviceProfile) -> None:
        """Biten aktif dakikayı profile ekler."""

        if profile.current_minute is None or profile.current_count == 0:
            return

        learned = self.is_learned(profile)
        limit = self.limit(profile) if learned else None

        if limit is None or profile.current_count < limit:
            profile.in_anomaly = False

        profile.learn(profile.current_count, limit)

    def add_profile(self, ip_address: str) -> DeviceProfile:
        """Yeni bir profil ekler; sınır doluysa en eskisini çıkarır."""

        if len(self.profiles) >= MAX_PROFILES:
            oldest = min(
                self.profiles,
                key=lambda ip_value: self.profiles[ip_value].current_minute or 0,
            )

            del self.profiles[oldest]

        profile = DeviceProfile()

        self.profiles[ip_address] = profile

        return profile

    def load(self, rows: list[dict[str, Any]]) -> None:
        """Veritabanındaki öğrenilmiş profilleri yükler."""

        for row in rows[:MAX_PROFILES]:
            self.profiles[row["ip_address"]] = DeviceProfile(
                mean=float(row["mean_packets"]),
                variance=float(row["variance"]),
                minutes=int(row["learned_minutes"]),
            )

    def export_changed(self) -> list[dict[str, Any]]:
        """Kaydedilmemiş profilleri döndürür ve kaydedildi sayar."""

        rows = []

        # list() sözlüğün tek seferde kopyalanmasını sağlar;
        # yakalama thread'i bu sırada yeni profil ekleyebilir.
        for ip_address, profile in list(self.profiles.items()):
            if not profile.changed:
                continue

            profile.changed = False

            rows.append(
                {
                    "ip_address": ip_address,
                    "mean_packets": profile.mean,
                    "variance": profile.variance,
                    "learned_minutes": profile.minutes,
                }
            )

        return rows
