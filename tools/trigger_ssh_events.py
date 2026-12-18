"""
Skrypt testowy generujący kontrolowane nieudane próby logowania SSH w środowisku laboratoryjnym.
Służy wyłącznie do lokalnego testowania potoku LogCollector -> Parquet -> LogAnalyzer (Brute-Force >= 5)
oraz weryfikacji odporności interfejsu DOM na znaczniki HTML w polu nazwy użytkownika.

UWAGA: Skrypt wymaga biblioteki `paramiko`, więc uruchamiaj go przy aktywnym `backend/.venv`.

Ograniczenie bezpieczeństwa:
Skrypt akceptuje wyłącznie adresy pętli zwrotnej (loopback) oraz prywatnych sieci lokalnych (RFC 1918),
aby uniemożliwić przypadkowe uruchomienie przeciwko publicznemu serwerowi w internecie.

Przykłady użycia:
    python tools/trigger_ssh_events.py --host 127.0.0.1 --port 2222 --count 6
    python tools/trigger_ssh_events.py --host 192.168.56.10 --port 22 --test-html-login
"""
import argparse  # Parsowanie parametrów wiersza poleceń (--host, --port, --user, --count, ...)
import ipaddress  # Walidacja IP i sprawdzenie, czy należy do sieci prywatnej lub loopback
import sys
import time
import paramiko  # Nawiązywanie testowych połączeń SSH z błędnym hasłem


def validate_lab_target(host_ip: str) -> None:
    """Blokuje wykonanie skryptu dla publicznych adresów IP (zabezpieczenie laboratoryjne)."""
    try:
        addr = ipaddress.ip_address(host_ip)
    except ValueError as exc:
        raise SystemExit(f"[BŁĄD] Niepoprawny adres IP '{host_ip}': {exc}") from exc

    # Zezwalamy wyłącznie na loopback (127.0.0.1 / ::1) oraz sieci prywatne (10.x, 172.16-31.x, 192.168.x).
    if not (addr.is_loopback or addr.is_private):
        raise SystemExit(
            f"[BLOKADA] Adres '{host_ip}' nie należy do sieci prywatnej ani loopback. "
            "Skrypt testowy działa wyłącznie na lokalnych maszynach laboratoryjnych."
        )


def run_ssh_attempts(host: str, port: int, username: str, count: int, delay: float) -> None:
    """Wysyła `count` nieudanych prób logowania hasłem na wskazany serwer SSH."""
    validate_lab_target(host)
    print(f"[INFO] Wysyłanie {count} testowych prób logowania SSH do {host}:{port} (użytkownik: {username})...")

    for idx in range(1, count + 1):
        client = paramiko.SSHClient()
        # Automatyczna akceptacja klucza hosta lokalnej VM.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            # Celowo przekazujemy błędne hasło i wyłączamy klucze (`look_for_keys=False`, `allow_agent=False`),
            # aby demon `sshd` po stronie Linuksa zapisał wpis `Failed password` lub `Invalid user` w `journalctl`.
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=f"wrong-lab-password-{idx}",
                timeout=4,
                look_for_keys=False,
                allow_agent=False,
            )
        except paramiko.AuthenticationException:
            # Oczekiwany rezultat testu — serwer SSH odrzucił hasło i zalogował incydent.
            print(f"  [{idx}/{count}] Odrzucono hasło (AuthenticationException) — zdarzenie zapisane w logu SSH.")
        except Exception as exc:
            # Inny błąd (np. VM wyłączona lub zły port) -> przerywamy natychmiast.
            print(f"  [{idx}/{count}] Błąd połączenia z {host}:{port}: {exc}")
            sys.exit(1)
        finally:
            client.close()

        # Krótka pauza między próbami, aby nie przeciążać demona `sshd` (limit MaxStartups).
        if idx < count and delay > 0:
            time.sleep(delay)

    print("[OK] Zakończono generowanie zdarzeń testowych SSH.")


def main() -> None:
    """Punkt wejścia CLI — odczytuje argumenty i uruchamia serię prób logowania."""
    parser = argparse.ArgumentParser(
        description="Generator testowych odrzuceń logowania SSH w lokalnej sieci laboratoryjnej."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Adres IP lokalnej maszyny / VM (domyślnie 127.0.0.1)")
    parser.add_argument("--port", type=int, default=22, help="Port SSH (np. 22 lub 2222 dla NAT Vagrant)")
    parser.add_argument("--user", default="siem_test_user", help="Testowa nazwa użytkownika")
    parser.add_argument("--count", type=int, default=6, help="Liczba nieudanych prób (domyślnie 6 pod próg >= 5)")
    parser.add_argument("--delay", type=float, default=0.3, help="Odstęp między próbami w sekundach")
    parser.add_argument(
        "--test-html-login",
        action="store_true",
        help="Używa loginu '<img_src=x_onerror=alert(1)>' do sprawdzenia bezpiecznego renderowania textContent w UI",
    )
    args = parser.parse_args()

    # Flaga `--test-html-login` podstawia bezpieczny payload testowy XSS (bez spacji, aby przeszedł w nazwie usera SSH).
    target_user = "<img_src=x_onerror=alert(1)>" if args.test_html_login else args.user
    # Twardy limit 1..25 prób zabezpiecza przed przypadkowym floodem logów.
    count = max(1, min(args.count, 25))
    run_ssh_attempts(args.host, args.port, target_user, count, args.delay)


if __name__ == "__main__":
    main()
