"""
Pakiet główny aplikacji backendowej FastAPI (`backend/app/`).

Organizacja podpakietów:
- `core/`     — odczyt `.env` (`config.py`) oraz kryptografia bcrypt + JWT (`security.py`),
- `models/`   — klasy tabel ORM SQLAlchemy 2.0,
- `schemas/`  — schematy walidacji wejścia/wyjścia Pydantic v2,
- `routers/`  — endpointy HTTP REST API (`/api/auth/*` oraz `/api/*`),
- `services/` — klient SSH, kolektor telemetrii/logów oraz analizator Parquet/pandas.
"""
