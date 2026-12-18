"""
Skrypt uruchomieniowy serwera REST API (FastAPI + Uvicorn).

Uruchomienie w terminalu (z katalogu backend/ przy aktywnym .venv):
    python run.py

Dostęp do interaktywnej dokumentacji OpenAPI/Swagger UI:
    http://127.0.0.1:8000/docs
"""
# Uvicorn to lekki serwer ASGI, który uruchamia aplikację FastAPI i odbiera żądania HTTP.
import uvicorn

# Blok `if __name__ == "__main__":` uruchamia się tylko wtedy, gdy plik odpalimy bezpośrednio
# komendą `python run.py` (nie wykona się, jeśli ktoś ten moduł zaimportuje).
if __name__ == "__main__":
    # "app.main:app" — wskazuje obiekt `app` (instancję FastAPI) w pliku `app/main.py`.
    # host="127.0.0.1" — nasłuch wyłącznie na lokalnym interfejsie loopback (bez wystawiania na zewnątrz).
    # port=8000 — standardowy port developerski backendu FastAPI (spójny z `frontend/js/api.js`).
    # reload=True — automatyczny restart serwera po każdej zapisanej zmianie w kodzie Pythona.
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
