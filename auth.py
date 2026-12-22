"""
İsteğe bağlı parola koruması.

NETWATCH_PASSWORD verilirse sayfalar, API ve canlı güncellemeler
(Socket.IO) yalnızca giriş yapıldıktan sonra açılır. NetWatch
zaten yalnızca bu bilgisayardan (127.0.0.1) erişilebilir; parola
aynı bilgisayarı kullanan başka kişilere karşı korur.
"""

import hashlib
import hmac
from collections import deque
from time import monotonic

# Bu süre içinde bu kadar hatalı denemeden sonra giriş
# geçici olarak kapanır (parola tahminini yavaşlatır).
MAX_FAILED_ATTEMPTS = 5
FAILED_ATTEMPT_WINDOW = 60


def password_matches(expected: str, given: str) -> bool:
    """
    Parolaları sabit sürede karşılaştırır. Özetler karşılaştırılır;
    böylece süre parolanın uzunluğunu da belli etmez.
    """

    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    given_digest = hashlib.sha256(given.encode("utf-8")).digest()

    return hmac.compare_digest(expected_digest, given_digest)


def is_safe_next_path(path: str | None) -> bool:
    """
    Girişten sonra gidilecek adres bu uygulamanın bir sayfası mı?
    Başka bir siteye yönlendirme (open redirect) engellenir.
    """

    if not path:
        return False

    return path.startswith("/") and not path.startswith(("//", "/\\"))


class LoginLimiter:
    """Son FAILED_ATTEMPT_WINDOW saniyedeki hatalı girişleri sayar."""

    def __init__(self) -> None:
        self.failures: deque[float] = deque()

    def remove_old(self, now: float) -> None:
        while self.failures and now - self.failures[0] >= FAILED_ATTEMPT_WINDOW:
            self.failures.popleft()

    def is_blocked(self, now: float | None = None) -> bool:
        now = monotonic() if now is None else now

        self.remove_old(now)

        return len(self.failures) >= MAX_FAILED_ATTEMPTS

    def record_failure(self, now: float | None = None) -> None:
        self.failures.append(monotonic() if now is None else now)

    def reset(self) -> None:
        self.failures.clear()
