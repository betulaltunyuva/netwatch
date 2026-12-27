"""
NetWatch'ın sayfaları ve API adresleri.

Hepsi tek bir Blueprint'e (main) bağlanır; adresler ve şablonlardaki
url_for("main.…") adları dosyalara bölünmekten etkilenmez:

- common.py: Blueprint, uygulama nesneleri, güvenlik başlıkları, CSRF
- account.py: parola koruması (giriş, çıkış)
- traffic.py: canlı panel, geçmiş, paket arama, cihazlar, alan adları
- alerts.py: uyarılar ve susturma
- settings.py: ayarlar ve bildirim durumu
- data.py: dışa aktarma ve temizlik
- health.py: sağlık kontrolü

Alt modüller içe aktarılınca adreslerini main'e ekler.
"""

from routes import account, alerts, data, health, settings, traffic
from routes.common import NetWatchServices, get_services, main

__all__ = [
    "NetWatchServices",
    "account",
    "alerts",
    "data",
    "get_services",
    "health",
    "main",
    "settings",
    "traffic",
]
