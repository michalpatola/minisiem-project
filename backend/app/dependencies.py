"""
Zależności aplikacji FastAPI (Dependency Injection).

Cyberbezpieczeństwo:
- Wstrzykiwanie zależności `get_current_user` wymusza uwierzytelnienie przed wykonaniem
  kodu endpointu (zasada Fail-Closed — domyślna odmowa dostępu).
- W przypadku błędnego, sfałszowanego lub przeterminowanego tokena natychmiast zwracany jest
  kod HTTP 401 Unauthorized z nagłówkiem `WWW-Authenticate: Bearer`.
"""
from typing import Generator
import jwt  # Wyjątki biblioteki PyJWT (np. błędny podpis, wygasły token)
from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.database import SessionLocal
from app.models.user import User
from app.core.security import decode_access_token

# Mechanizm: OAuth2PasswordBearer szuka nagłówka `Authorization: Bearer <token>`.
# Parametr `tokenUrl="/api/auth/login"` informuje przycisk "Authorize" w Swagger UI, gdzie się zalogować.
# Parametr `auto_error=False` sprawia, że brak nagłówka Authorization NIE rzuca od razu błędu 401 —
# dzięki temu niżej możemy sprawdzić zapasowo bezpieczne ciasteczko sesyjne `HttpOnly` (po odświeżeniu F5).
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)


def get_db() -> Generator[Session, None, None]:
    """
    Zarządza cyklem życia sesji bazy danych dla pojedynczego żądania HTTP (wzorzec Dependency Injection).
    FastAPI wywołuje kod przed `yield`, przekazuje sesję `db` do endpointu,
    a po zakończeniu obsługi żądania (nawet przy wyjątku) zawsze wykonuje `finally: db.close()`.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    request: Request,
    token: str | None = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> User:
    """
    Ekstrahuje tożsamość użytkownika z nagłówka Authorization (Bearer) LUB ciasteczka HttpOnly.

    Cyberbezpieczeństwo (Podejście B - Złoty Standard):
    - Jeśli żądanie pochodzi ze Swagger UI, testów DAST lub klienta CLI, token przekazywany jest w nagłówku.
    - Jeśli żądanie pochodzi z przeglądarki po odświeżeniu (F5), token trafia w ciasteczku `HttpOnly`,
      do którego JavaScript nie ma dostępu (ochrona przed kradzieżą tokena przez XSS).
    """
    # Wspólny wyjątek 401 — zwracany w każdym przypadku problemu z sesją,
    # aby nie zdradzać atakującemu przyczyny odrzucenia tokena.
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Nieprawidłowy lub wygasły token autoryzacyjny",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # 1. Priorytet: nagłówek `Authorization: Bearer <token>` (przekazany przez `oauth2_scheme`).
    # 2. Alternatywa: ciasteczko `HttpOnly` o nazwie `access_token` z bieżącego żądania HTTP.
    actual_token = token or request.cookies.get("access_token")
    if not actual_token:
        raise credentials_exception

    try:
        # Weryfikacja podpisu kryptograficznego HMAC-SHA256, algorytmu (odrzuca `alg: none`)
        # oraz terminu ważności (`exp`).
        payload = decode_access_token(actual_token)
        # Claim `sub` (Subject) zawiera nazwę zalogowanego użytkownika (ustawioną w `routers/auth.py`).
        username: str | None = payload.get("sub")
        if username is None:
            raise credentials_exception
    except (jwt.PyJWTError, jwt.ExpiredSignatureError):
        # 🛡️ Ochrona przed fałszowaniem tokena (Tampering) oraz tokenami wygasłymi
        raise credentials_exception

    # Pobranie aktualnego rekordu użytkownika z bazy (gwarantuje też, że rola `user.role` jest świeża
    # i konto nie zostało w międzyczasie usunięte).
    stmt = select(User).where(User.username == username)
    user = db.scalars(stmt).first()
    if user is None:
        raise credentials_exception

    return user
