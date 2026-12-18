"""
Moduł kryptografii i bezpieczeństwa (Haszowanie haseł + JWT).

Zagadnienia cyberbezpieczeństwa:
1. Haszowanie haseł (bcrypt):
   - W przeciwieństwie do szybkich funkcji MD5/SHA256, bcrypt jest funkcją powolną (CPU/memory-intensive)
     z regulowanym kosztem (work factor).
   - Automatycznie generuje unikalną sól (salt) dla każdego hasła, co całkowicie unieszkodliwia
     ataki tablicami tęczowymi (rainbow tables).
2. JSON Web Token (JWT):
   - Bezstanowy (stateless) mechanizm autoryzacji: serwer nie musi trzymać stanu sesji w pamięci.
   - Podpis cyfrowy HMAC-SHA256 gwarantuje integralność i autentyczność payloadu (ochrona przed tamperingiem).
   - Ograniczony czas życia (claim `exp`) zmniejsza okno czasowe ataku przy kradzieży tokena (np. z XSS).
   - WAŻNE: Payload JWT jest zakodowany Base64Url, a NIE szyfrowany – każdy może odczytać jego treść!
"""
from datetime import datetime, timedelta, timezone
import bcrypt  # Funkcja skrótu haseł odporna na ataki brute-force GPU
import jwt  # Biblioteka PyJWT do tworzenia i weryfikacji tokenów JWT
from app.core.config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES


def hash_password(password: str) -> str:
    """
    Haszuje hasło tekstowe algorytmem bcrypt z losową solą.
    Zwraca gotowy napis UTF-8 zawierający algorytm, koszt, sól i skrót (do zapisu w kolumnie `hashed_password`).
    """
    # Biblioteka `bcrypt` operuje na bajtach (`bytes`), dlatego kodujemy napis UTF-8.
    pwd_bytes = password.encode("utf-8")
    # `rounds=12` oznacza 2^12 iteracji — celowo spowalnia odgadywanie haseł przy wycieku bazy.
    salt = bcrypt.gensalt(rounds=12)
    hashed_bytes = bcrypt.hashpw(pwd_bytes, salt)
    # Dekodujemy wynik z powrotem na `str`, aby zapisać go w kolumnie tekstowej SQLite.
    return hashed_bytes.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Porównuje podane hasło z zapisanym haszem bcrypt w czasie stałym (constant-time comparison),
    co zapobiega atakom czasowym (timing attacks).
    """
    try:
        # `bcrypt.checkpw` sam odczytuje sól i parametr `rounds` z zapisanego `hashed_password`.
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8")
        )
    except Exception:
        # Np. uszkodzony lub niepoprawny format hasza w bazie -> bezpieczna odmowa (False).
        return False


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    """
    Generuje podpisany token JWT z przekazanymi claimami (np. `{"sub": "admin"}`)
    oraz automatycznymi znacznikami czasu `iat` (wydania) i `exp` (wygaśnięcia).
    """
    # Pracujemy na kopii słownika, aby nie modyfikować danych przekazanych przez wywołującego.
    to_encode = data.copy()
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    # Standardowe claimy JWT: `exp` (Expiration Time) i `iat` (Issued At).
    # Claim `exp` jest automatycznie sprawdzany przez `jwt.decode` przy każdym żądaniu.
    to_encode.update({"exp": expire, "iat": now})
    # Podpisujemy payload kluczem `SECRET_KEY` algorytmem `ALGORITHM` (HS256).
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> dict:
    """
    Weryfikuje podpis kryptograficzny oraz ważność tokena JWT i zwraca jego payload jako słownik.
    Rzuca wyjątki `jwt.PyJWTError` przy podrobionym podpisie, błędnym algorytmie (`alg: none`) lub wygaśnięciu.
    """
    # Jawne podanie `algorithms=[ALGORITHM]` blokuje klasyczny atak `alg: none` i zamianę algorytmu.
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
