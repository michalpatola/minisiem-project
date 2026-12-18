"""
Schematy Pydantic dla tokenów JWT (`app/schemas/token.py`).

Cyberbezpieczeństwo (RFC 6750):
- Typ tokenu `bearer` oznacza, że okaziciel (bearer) tokenu jest traktowany jako uwierzytelniony podmiot.
- Token nie może być podatny na manipulacje, dlatego używamy kryptograficznego podpisu HMAC-SHA256.
"""
from pydantic import BaseModel


class Token(BaseModel):
    """Odpowiedź JSON zwracana przez `POST /api/auth/login` (format zgodny ze standardem OAuth2)."""

    # Podpisany ciąg JWT (trzy części oddzielone kropkami: header.payload.signature).
    access_token: str
    # Typ tokenu wymagany w nagłówku `Authorization: Bearer <access_token>`.
    token_type: str = "bearer"


class TokenData(BaseModel):
    """Pomocniczy model reprezentujący dane odczytane z payloadu tokena JWT."""

    # Nazwa użytkownika z claimu `sub` (lub None, jeśli brak).
    username: str | None = None
