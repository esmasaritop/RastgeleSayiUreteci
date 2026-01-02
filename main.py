import hashlib
from collections import Counter
import statistics as stats


class LCG:
    """
    Linear Congruential Generator (LCG)
    x_{n+1} = (a*x_n + c) mod m
    Kriptografik amaçla kullanma.
    """
    def __init__(self, seed: int, a: int = 1103515245, c: int = 12345, m: int = 2**31):
        self.a = a
        self.c = c
        self.m = m
        self.state = seed % m

    def next_int(self) -> int:
        self.state = (self.a * self.state + self.c) % self.m
        return self.state

    def randint(self, low: int, high: int) -> int:
        if low > high:
            raise ValueError("low > high olamaz")
        span = high - low + 1
        return low + (self.next_int() % span)

    def random(self) -> float:
        return self.next_int() / self.m


class SHA256PRNG:
    """
    Deterministik PRNG: sha256(seed_bytes || counter_8bytes)
    Daha "zor tahmin edilir" ama yine de sistem CSPRNG yerine geçmez.
    """
    def __init__(self, seed: bytes):
        if not isinstance(seed, (bytes, bytearray)) or len(seed) == 0:
            raise ValueError("seed bytes olmalı ve boş olmamalı")
        self.seed = bytes(seed)
        self.counter = 0
        self.pool = b""
        self.pool_i = 0

    def _refill(self):
        ctr = self.counter.to_bytes(8, "big", signed=False)
        self.pool = hashlib.sha256(self.seed + ctr).digest()  # 32 bytes
        self.pool_i = 0
        self.counter += 1

    def randbytes(self, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            if self.pool_i >= len(self.pool):
                self._refill()
            take = min(n - len(out), len(self.pool) - self.pool_i)
            out += self.pool[self.pool_i:self.pool_i + take]
            self.pool_i += take
        return bytes(out)

    def next_int(self, bits: int = 32) -> int:
        if bits <= 0:
            raise ValueError("bits > 0 olmalı")
        nbytes = (bits + 7) // 8
        x = int.from_bytes(self.randbytes(nbytes), "big")
        extra = nbytes * 8 - bits
        if extra:
            x >>= extra
        return x

    def randint(self, low: int, high: int) -> int:
        if low > high:
            raise ValueError("low > high olamaz")
        span = high - low + 1
        # bias azaltmak için rejection sampling
        k = span.bit_length()
        while True:
            r = self.next_int(k)
            if r < span:
                return low + r

    def random(self) -> float:
        # 53-bit mantissa benzeri (double'a yakın)
        return self.next_int(53) / (2**53)


def run_basic_demo(rng, n=20, mode="int", low=1, high=100):
    print("\n--- Üretilen değerler ---")
    values = []
    if mode == "int":
        for _ in range(n):
            values.append(rng.next_int() if hasattr(rng, "next_int") else None)
    elif mode == "randint":
        for _ in range(n):
            values.append(rng.randint(low, high))
    elif mode == "random":
        for _ in range(n):
            values.append(rng.random())
    else:
        raise ValueError("mode hatalı")

    for i, v in enumerate(values, 1):
        print(f"{i:3d}: {v}")

    return values


def quick_uniformity_check(rng, trials=10000, low=1, high=10):
    """
    Basit frekans kontrolü: randint(low,high) dağılımına bak.
    """
    counts = Counter(rng.randint(low, high) for _ in range(trials))
    span = high - low + 1
    expected = trials / span

    print("\n--- Hızlı dağılım kontrolü (randint) ---")
    print(f"Aralık: [{low}, {high}]  Deneme: {trials}  Beklenen her değer ~ {expected:.1f}\n")

    for x in range(low, high + 1):
        print(f"{x:>2}: {counts.get(x, 0)}")

    # Basit chi-square (yaklaşık yorum)
    chi2 = sum(((counts.get(x, 0) - expected) ** 2) / expected for x in range(low, high + 1))
    print(f"\nChi-square (yaklaşık): {chi2:.2f}  (düşük olması genelde daha iyi)")

    freqs = [counts.get(x, 0) for x in range(low, high + 1)]
    print(f"Min/Max: {min(freqs)} / {max(freqs)}")


def main():
    print("PRNG Demo (Python)")
    print("1) LCG (klasik)")
    print("2) SHA256 (seed+counter)")

    choice = input("Seçim (1/2): ").strip()

    if choice == "1":
        seed_str = input("Seed (tam sayı, örn 123456): ").strip()
        seed = int(seed_str)
        rng = LCG(seed=seed)
        print("\nLCG seçildi.")
    elif choice == "2":
        seed_text = input("Seed (metin, örn demo-seed-123): ").strip()
        rng = SHA256PRNG(seed=seed_text.encode("utf-8"))
        print("\nSHA256PRNG seçildi.")
    else:
        print("Hatalı seçim.")
        return

    print("\nNe üretelim?")
    print("1) next_int() (ham tamsayı)")
    print("2) randint(low, high)")
    print("3) random() [0,1)")

    mode_choice = input("Seçim (1/2/3): ").strip()
    if mode_choice == "1":
        n = int(input("Kaç sayı? (örn 20): ").strip() or "20")
        vals = run_basic_demo(rng, n=n, mode="int")
        # basit istatistik
        if vals:
            print("\n--- Basit istatistik ---")
            print("Ortalama:", stats.mean(vals))
            print("Std sapma:", stats.pstdev(vals))
    elif mode_choice == "2":
        low = int(input("low (örn 1): ").strip() or "1")
        high = int(input("high (örn 100): ").strip() or "100")
        n = int(input("Kaç sayı? (örn 20): ").strip() or "20")
        vals = run_basic_demo(rng, n=n, mode="randint", low=low, high=high)

        # dağılım kontrolü isteğe bağlı
        ans = input("\nHızlı dağılım testi yapayım mı? (E/H): ").strip().lower()
        if ans in ("e", "evet", "y", "yes"):
            trials = int(input("Deneme sayısı (örn 10000): ").strip() or "10000")
            t_low = int(input("Test low (örn 1): ").strip() or str(low))
            t_high = int(input("Test high (örn 10): ").strip() or "10")
            quick_uniformity_check(rng, trials=trials, low=t_low, high=t_high)
    elif mode_choice == "3":
        n = int(input("Kaç sayı? (örn 10): ").strip() or "10")
        vals = run_basic_demo(rng, n=n, mode="random")
        if vals:
            print("\n--- Basit istatistik ---")
            print("Ortalama:", stats.mean(vals))
            print("Std sapma:", stats.pstdev(vals))
            print("Min/Max:", min(vals), "/", max(vals))
    else:
        print("Hatalı seçim.")
        return


if __name__ == "__main__":
    main()
