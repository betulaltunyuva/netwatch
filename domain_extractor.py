import re
from collections import OrderedDict
from collections.abc import Hashable
from time import monotonic
from typing import Any

try:
    # scapy.all bütün protokol katmanlarını yükler (paketlerin tam
    # çözümlenmesi için); sınıflar tanımlandıkları modüllerden alınır.
    import scapy.all  # noqa: F401
    from scapy.layers.dns import DNS
    from scapy.layers.inet import TCP, UDP
    from scapy.packet import Raw

    SCAPY_AVAILABLE = True

except Exception:
    SCAPY_AVAILABLE = False


# Geçerli bir alan adı: noktayla ayrılmış en az iki etiket,
# her etiket en fazla 63, toplam en fazla 253 karakter.
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
    r"(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$"
)

# İnternet sitesi olmayan, yalnızca yerel ağda veya
# ters DNS sorgularında kullanılan alan adları.
IGNORED_DOMAIN_SUFFIXES = (
    ".arpa",
    ".local",
)

HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
)

DNS_PORT = 53

TLS_HANDSHAKE_RECORD = 0x16
TLS_CLIENT_HELLO = 0x01
TLS_SERVER_NAME_EXTENSION = 0x0000

# TLS kaydının en büyük boyutu (16 KB + başlık).
MAX_TLS_RECORD_SIZE = 16384 + 5


def normalize_domain(value: Any) -> str | None:
    """
    Alan adını küçük harfe çevirir ve doğrular.

    Geçersiz değerler, IP adresleri ve yerel
    ağ adları için None döndürür.
    """

    if value is None:
        return None

    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")

        except UnicodeDecodeError:
            return None

    domain = str(value).strip().lower().rstrip(".")

    if not DOMAIN_PATTERN.match(domain):
        return None

    if domain.endswith(IGNORED_DOMAIN_SUFFIXES):
        return None

    # 192.168.1.1 gibi IP adresleri alan adı değildir.
    if domain.replace(".", "").isdigit():
        return None

    return domain


def read_number(data: bytes, position: int, size: int) -> int:
    """
    Verinin belirtilen konumundan büyük uçlu (big-endian)
    bir sayı okur. Veri yetersizse ValueError verir.
    """

    end = position + size

    if position < 0 or end > len(data):
        raise ValueError("Not enough data")

    return int.from_bytes(data[position:end], "big")


def get_client_hello_length(data: bytes) -> int | None:
    """
    Veri bir TLS ClientHello kaydıyla başlıyorsa kaydın
    toplam uzunluğunu, başlamıyorsa None döndürür.
    """

    if len(data) < 6:
        return None

    if (
        data[0] != TLS_HANDSHAKE_RECORD
        or data[1] != 0x03
        or data[5] != TLS_CLIENT_HELLO
    ):
        return None

    return 5 + read_number(data, 3, 2)


def extract_tls_sni(data: bytes) -> str | None:
    """
    TLS ClientHello mesajındaki Server Name Indication
    (SNI) alanından bağlanılan sitenin adını okur.

    Bu alan şifrelenmeden gönderilir; bağlantının içeriği
    çözülmez. Veri eksikse ve SNI eksik kısımdaysa None döner.
    """

    try:
        if get_client_hello_length(data) is None:
            return None

        # Kayıt başlığı (5) + el sıkışma başlığı (4)
        # + istemci sürümü (2) + rastgele değer (32).
        position = 5 + 4 + 2 + 32

        session_id_length = read_number(data, position, 1)
        position += 1 + session_id_length

        cipher_suites_length = read_number(data, position, 2)
        position += 2 + cipher_suites_length

        compression_length = read_number(data, position, 1)
        position += 1 + compression_length

        extensions_length = read_number(data, position, 2)
        position += 2

        extensions_end = min(len(data), position + extensions_length)

        while position + 4 <= extensions_end:
            extension_type = read_number(data, position, 2)
            extension_length = read_number(data, position + 2, 2)
            position += 4

            if extension_type == TLS_SERVER_NAME_EXTENSION:
                # Liste uzunluğu (2) + ad türü (1) + ad uzunluğu (2).
                name_type = read_number(data, position + 2, 1)
                name_length = read_number(data, position + 3, 2)
                name_start = position + 5

                if name_type != 0 or name_start + name_length > len(data):
                    return None

                return normalize_domain(data[name_start : name_start + name_length])

            position += extension_length

    except ValueError:
        return None

    return None


def extract_http_host(data: bytes) -> str | None:
    """
    Şifresiz HTTP isteğindeki Host başlığını okur.
    """

    if not data.startswith(HTTP_METHODS):
        return None

    header_block = data[:4096].split(b"\r\n\r\n", 1)[0]

    for line in header_block.split(b"\r\n")[1:]:
        name, separator, value = line.partition(b":")

        if not separator or name.strip().lower() != b"host":
            continue

        host = value.strip()

        # example.com:8080 -> example.com
        if host.count(b":") == 1:
            host = host.split(b":", 1)[0]

        return normalize_domain(host)

    return None


def extract_dns_query_domains(dns_layer: Any) -> list[str]:
    """
    DNS sorgusundaki (yanıt değil) alan adlarını döndürür.
    """

    if int(dns_layer.qr) != 0:
        return []

    questions = dns_layer.qd

    if questions is None:
        return []

    if not isinstance(questions, list):
        questions = [questions]

    domains = []

    for question in questions:
        domain = normalize_domain(getattr(question, "qname", None))

        if domain and domain not in domains:
            domains.append(domain)

    return domains


class ClientHelloBuffer:
    """
    Birden fazla TCP parçasına bölünen ClientHello
    mesajlarını birleştirir.

    Güncel tarayıcılar (ör. Chrome, Edge) büyük ClientHello
    gönderir ve SNI alanı ikinci parçada kalabilir.
    """

    MAX_FLOWS = 256
    MAX_AGE_SECONDS = 5

    def __init__(self) -> None:
        # Bağlantı anahtarı -> (eklenme zamanı, veri)
        self.flows: OrderedDict[Hashable, tuple[float, bytes]] = OrderedDict()

    def remove_expired(self, current_time: float) -> None:
        """Süresi dolmuş yarım mesajları siler."""

        expired_keys = [
            flow_key
            for flow_key, (added_at, _) in self.flows.items()
            if current_time - added_at > self.MAX_AGE_SECONDS
        ]

        for flow_key in expired_keys:
            del self.flows[flow_key]

    def extract_sni(
        self, flow_key: Hashable, payload: bytes, current_time: float | None = None
    ) -> str | None:
        """
        Yeni TCP verisini ekler ve SNI bulunursa döndürür.
        """

        if not payload:
            return None

        if current_time is None:
            current_time = monotonic()

        self.remove_expired(current_time)

        buffered = self.flows.pop(flow_key, None)

        if buffered is not None and get_client_hello_length(payload) is None:
            data = buffered[1] + payload

        elif get_client_hello_length(payload) is not None:
            data = payload

        else:
            return None

        server_name = extract_tls_sni(data)

        if server_name:
            return server_name

        expected_length = get_client_hello_length(data)

        # Mesaj henüz tamamlanmadıysa sonraki parçayı bekler.
        if (
            expected_length is not None
            and len(data) < expected_length
            and len(data) < MAX_TLS_RECORD_SIZE
        ):
            self.flows[flow_key] = (current_time, data)

            while len(self.flows) > self.MAX_FLOWS:
                self.flows.popitem(last=False)

        return None


class DomainExtractor:
    """
    Paketlerden cihazların bağlandığı alan adlarını çıkarır.

    Kaynaklar:
    - DNS: cihazın sorduğu alan adı
    - TLS: HTTPS bağlantısındaki SNI alanı
    - HTTP: şifresiz isteklerdeki Host başlığı
    """

    def __init__(self) -> None:
        self.client_hello_buffer = ClientHelloBuffer()

    def extract(
        self,
        packet: Any,
        source_ip: str,
        destination_ip: str,
        source_port: int | None,
        destination_port: int | None,
    ) -> list[tuple[str, str]]:
        """
        (alan adı, kaynak) çiftlerinden oluşan liste döndürür.
        """

        if not SCAPY_AVAILABLE:
            return []

        if packet.haslayer(UDP):
            if destination_port == DNS_PORT and packet.haslayer(DNS):
                return [
                    (domain, "DNS") for domain in extract_dns_query_domains(packet[DNS])
                ]

            return []

        if not packet.haslayer(TCP):
            return []

        tcp_payload = packet[TCP].payload

        if isinstance(tcp_payload, Raw):
            data = tcp_payload.load

        elif tcp_payload:
            data = bytes(tcp_payload)

        else:
            return []

        flow_key = (source_ip, source_port, destination_ip, destination_port)

        server_name = self.client_hello_buffer.extract_sni(flow_key, data)

        if server_name:
            return [(server_name, "TLS")]

        http_host = extract_http_host(data)

        if http_host:
            return [(http_host, "HTTP")]

        return []
