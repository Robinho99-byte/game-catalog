"""
Estrutura (skeleton) de um sistema em Python:

- Ingestão de dados de uma API de jogos (polling ou webhook).
- Persistência em banco SQL (SQLAlchemy).
- Detecção de sequência numérica definida pelo usuário.
- Notificação via Telegram.
- Interface Web (FastAPI) com login via Firebase Google Auth (ID Token).
- Organização em camadas (config, db, services, routes, worker).

Observações:
- Este código é uma base estrutural; você precisará preencher detalhes da API de jogos e regras.
- Para login Firebase: o frontend obtém o ID token via Google Sign-In e envia ao backend.
- O backend valida o token usando firebase-admin.

Requisitos (exemplo):
  pip install fastapi uvicorn sqlalchemy pydantic pydantic-settings requests firebase-admin python-telegram-bot==20.* apscheduler

(Se preferir Postgres: pip install psycopg2-binary)
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional, List, Dict

import requests
from fastapi import FastAPI, Depends, HTTPException, Header
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings
from sqlalchemy import (
    create_engine,
    String,
    Integer,
    DateTime,
    Text,
    ForeignKey,
    Boolean,
    select,
    desc,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, Session, sessionmaker

# Firebase Admin
import firebase_admin
from firebase_admin import auth as fb_auth, credentials

# Telegram (python-telegram-bot)
from telegram import Bot


# =========================
# CONFIG
# =========================

class Settings(BaseSettings):
    # Web
    app_name: str = "Game Bot"
    env: str = "dev"

    # SQL
    database_url: str = "sqlite:///./app.db"  # troque para postgres se quiser

    # Firebase Admin SDK
    firebase_service_account_json_path: str = "./firebase-service-account.json"

    # Telegram
    telegram_bot_token: str = "CHANGE_ME"
    telegram_default_chat_id: Optional[str] = None  # opcional; por usuário fica na tabela

    # Game API
    game_api_base_url: str = "https://example-game-api.com"
    game_api_key: str = "CHANGE_ME"
    game_api_poll_interval_seconds: int = 10

    class Config:
        env_file = ".env"


settings = Settings()


# =========================
# DB SETUP
# =========================

class Base(DeclarativeBase):
    pass


engine = create_engine(settings.database_url, echo=False, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# =========================
# MODELS
# =========================

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    # Firebase UID
    firebase_uid: Mapped[str] = mapped_column(String(128), unique=True, index=True)

    email: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    display_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    telegram_chat_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    sequences: Mapped[List[SequenceRule]] = relationship(back_populates="user")  # type: ignore[name-defined]


class SequenceRule(Base):
    __tablename__ = "sequence_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)

    # exemplo: sequência [1, 2, 3, 4]
    pattern_json: Mapped[str] = mapped_column(Text)

    # janela de checagem: quantos últimos números considerar por fonte/jogo
    window_size: Mapped[int] = mapped_column(Integer, default=50)

    enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    user: Mapped[User] = relationship(back_populates="sequences")


class GameEvent(Base):
    """
    Armazena eventos/rodadas vindas da API.
    Adapte os campos conforme a API real.
    """
    __tablename__ = "game_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)

    provider: Mapped[str] = mapped_column(String(64), index=True, default="game_api")
    game_id: Mapped[str] = mapped_column(String(128), index=True)
    round_id: Mapped[str] = mapped_column(String(128), index=True)

    # número(s) relevantes para a detecção
    number_value: Mapped[int] = mapped_column(Integer, index=True)

    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    raw_payload_json: Mapped[str] = mapped_column(Text)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


# =========================
# SCHEMAS (API)
# =========================

class SequenceCreate(BaseModel):
    pattern: List[int] = Field(..., min_length=1)
    window_size: int = Field(default=50, ge=1, le=500)
    enabled: bool = True


class SequenceOut(BaseModel):
    id: int
    pattern: List[int]
    window_size: int
    enabled: bool
    created_at: datetime


class ProfileUpdate(BaseModel):
    telegram_chat_id: str = Field(..., min_length=3, max_length=64)


# =========================
# FIREBASE AUTH (BACKEND)
# =========================

def init_firebase_admin() -> None:
    # Evita inicializar duas vezes
    if not firebase_admin._apps:
        cred = credentials.Certificate(settings.firebase_service_account_json_path)
        firebase_admin.initialize_app(cred)


def verify_firebase_id_token(authorization: Optional[str]) -> dict:
    """
    Espera header:
      Authorization: Bearer <FIREBASE_ID_TOKEN>
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")

    token = authorization.split(" ", 1)[1].strip()
    try:
        decoded = fb_auth.verify_id_token(token)
        return decoded
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid Firebase token")


def get_current_user(
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(default=None),
) -> User:
    decoded = verify_firebase_id_token(authorization)
    firebase_uid = decoded["uid"]
    email = decoded.get("email")
    name = decoded.get("name") or decoded.get("displayName")

    user = db.scalar(select(User).where(User.firebase_uid == firebase_uid))
    if not user:
        user = User(firebase_uid=firebase_uid, email=email, display_name=name)
        db.add(user)
        db.commit()
        db.refresh(user)
    else:
        # opcional: atualizar dados
        if email and user.email != email:
            user.email = email
        if name and user.display_name != name:
            user.display_name = name
        db.commit()
    return user


# =========================
# SERVICES: GAME API CLIENT
# =========================

class GameApiClient:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def fetch_latest_events(self) -> List[Dict[str, Any]]:
        """
        Adapte ao endpoint real da sua API de jogos.
        Deve retornar uma lista de eventos com:
          - game_id, round_id, number_value, occurred_at, raw_payload
        """
        url = f"{self.base_url}/events/latest"
        headers = {"Authorization": f"Bearer {self.api_key}"}
        r = requests.get(url, headers=headers, timeout=15)
        r.raise_for_status()
        data = r.json()

        # Exemplo de normalização:
        events = []
        for item in data.get("events", []):
            events.append(
                {
                    "game_id": str(item["gameId"]),
                    "round_id": str(item["roundId"]),
                    "number_value": int(item["number"]),
                    "occurred_at": datetime.fromisoformat(item["occurredAt"].replace("Z", "+00:00")),
                    "raw_payload": item,
                }
            )
        return events


# =========================
# SERVICES: TELEGRAM
# =========================

class TelegramNotifier:
    def __init__(self, bot_token: str):
        self.bot = Bot(token=bot_token)

    def notify(self, chat_id: str, message: str) -> None:
        # sync call; em produção, ideal enfileirar (Celery/RQ) ou usar async
        self.bot.send_message(chat_id=chat_id, text=message)


# =========================
# SERVICES: SEQUENCE DETECTION
# =========================

def contains_subsequence(haystack: List[int], needle: List[int]) -> bool:
    """
    Retorna True se 'needle' aparece contíguo dentro de 'haystack'.
    Ex: haystack=[5,1,2,3,9], needle=[1,2,3] => True
    """
    if not needle or len(needle) > len(haystack):
        return False
    n = len(needle)
    for i in range(len(haystack) - n + 1):
        if haystack[i : i + n] == needle:
            return True
    return False


@dataclass
class DetectionHit:
    user_id: int
    rule_id: int
    game_id: str
    pattern: List[int]
    window: List[int]


class SequenceDetector:
    def detect_for_all_users(self, db: Session, game_id: str) -> List[DetectionHit]:
        """
        Estratégia simples:
        - Para cada regra ativa, pega os últimos N eventos do game_id
        - Verifica se a sequência aparece
        - Retorna hits (depois notifica)
        """
        hits: List[DetectionHit] = []

        rules = db.scalars(select(SequenceRule).where(SequenceRule.enabled == True)).all()  # noqa: E712
        for rule in rules:
            pattern = json.loads(rule.pattern_json)

            rows = db.scalars(
                select(GameEvent)
                .where(GameEvent.game_id == game_id)
                .order_by(desc(GameEvent.occurred_at))
                .limit(rule.window_size)
            ).all()

            window = [e.number_value for e in reversed(rows)]  # ordem cronológica
            if contains_subsequence(window, pattern):
                hits.append(
                    DetectionHit(
                        user_id=rule.user_id,
                        rule_id=rule.id,
                        game_id=game_id,
                        pattern=pattern,
                        window=window,
                    )
                )
        return hits


# =========================
# WORKER (POLLING LOOP)
# =========================

class PollingWorker:
    def __init__(
        self,
        db_factory=sessionmaker,
        api_client: GameApiClient | None = None,
        detector: SequenceDetector | None = None,
        notifier: TelegramNotifier | None = None,
    ):
        self.db_factory = db_factory
        self.api_client = api_client or GameApiClient(settings.game_api_base_url, settings.game_api_key)
        self.detector = detector or SequenceDetector()
        self.notifier = notifier or TelegramNotifier(settings.telegram_bot_token)

    def upsert_event(self, db: Session, e: Dict[str, Any]) -> bool:
        """
        Insere evento se ainda não existir (por provider+game_id+round_id).
        Retorna True se foi inserido.
        """
        exists = db.scalar(
            select(GameEvent).where(
                GameEvent.provider == "game_api",
                GameEvent.game_id == e["game_id"],
                GameEvent.round_id == e["round_id"],
            )
        )
        if exists:
            return False

        obj = GameEvent(
            provider="game_api",
            game_id=e["game_id"],
            round_id=e["round_id"],
            number_value=e["number_value"],
            occurred_at=e["occurred_at"],
            raw_payload_json=json.dumps(e["raw_payload"], ensure_ascii=False),
        )
        db.add(obj)
        db.commit()
        return True

    def run_forever(self) -> None:
        while True:
            db = self.db_factory()
            try:
                events = self.api_client.fetch_latest_events()
                inserted_game_ids = set()

                for e in events:
                    inserted = self.upsert_event(db, e)
                    if inserted:
                        inserted_game_ids.add(e["game_id"])

                # detectar apenas nos jogos que tiveram eventos novos
                for game_id in inserted_game_ids:
                    hits = self.detector.detect_for_all_users(db, game_id=game_id)
                    for hit in hits:
                        user = db.get(User, hit.user_id)
                        if not user or not user.telegram_chat_id:
                            continue
                        msg = (
                            f"Sequência detectada no jogo {hit.game_id}!\n"
                            f"Padrão: {hit.pattern}\n"
                            f"Janela (últimos): {hit.window[-min(len(hit.window), 30):]}"
                        )
                        self.notifier.notify(user.telegram_chat_id, msg)

            except Exception as ex:
                # Em produção: log estruturado (logging + Sentry)
                print("Worker error:", ex)
            finally:
                db.close()

            time.sleep(settings.game_api_poll_interval_seconds)


# =========================
# WEB APP (FASTAPI)
# =========================

app = FastAPI(title=settings.app_name)


@app.on_event("startup")
def on_startup() -> None:
    init_firebase_admin()
    Base.metadata.create_all(engine)


@app.get("/health")
def health() -> dict:
    return {"ok": True, "ts": datetime.now(timezone.utc).isoformat()}


@app.get("/me")
def me(user: User = Depends(get_current_user)) -> dict:
    return {
        "id": user.id,
        "firebase_uid": user.firebase_uid,
        "email": user.email,
        "display_name": user.display_name,
        "telegram_chat_id": user.telegram_chat_id,
        "created_at": user.created_at,
    }


@app.put("/me/telegram", response_model=dict)
def update_telegram(
    payload: ProfileUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    user.telegram_chat_id = payload.telegram_chat_id
    db.add(user)
    db.commit()
    return {"ok": True}


@app.post("/sequences", response_model=SequenceOut)
def create_sequence(
    payload: SequenceCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> SequenceOut:
    rule = SequenceRule(
        user_id=user.id,
        pattern_json=json.dumps(payload.pattern),
        window_size=payload.window_size,
        enabled=payload.enabled,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return SequenceOut(
        id=rule.id,
        pattern=json.loads(rule.pattern_json),
        window_size=rule.window_size,
        enabled=rule.enabled,
        created_at=rule.created_at,
    )


@app.get("/sequences", response_model=list[SequenceOut])
def list_sequences(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> list[SequenceOut]:
    rules = db.scalars(select(SequenceRule).where(SequenceRule.user_id == user.id).order_by(desc(SequenceRule.id))).all()
    return [
        SequenceOut(
            id=r.id,
            pattern=json.loads(r.pattern_json),
            window_size=r.window_size,
            enabled=r.enabled,
            created_at=r.created_at,
        )
        for r in rules
    ]


@app.delete("/sequences/{rule_id}", response_model=dict)
def delete_sequence(
    rule_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict:
    rule = db.scalar(select(SequenceRule).where(SequenceRule.id == rule_id, SequenceRule.user_id == user.id))
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()
    return {"ok": True}


# =========================
# FRONTEND (NOTAS)
# =========================
"""
Frontend (ex.: React/Next/Vite):
- Implementar Google Sign-In via Firebase Auth (client SDK).
- Após login: obter ID token:
    const token = await firebase.auth().currentUser.getIdToken();
- Enviar nas requisições ao backend:
    Authorization: Bearer <token>

Rotas importantes:
- GET /me
- PUT /me/telegram  (usuário cola o chat_id ou você cria fluxo /start e coleta automaticamente)
- POST /sequences  (usuário define a sequência)
- GET /sequences

Produção:
- Separar worker em processo separado (systemd, Docker compose).
- Usar Postgres + migrations (Alembic).
- Usar fila para notificações (Celery/RQ) e rate limit do Telegram.
- Evitar detecções repetidas: salvar tabela de \"hits\" (rule_id + round_id) para deduplicar.
"""


# =========================
# ENTRYPOINTS
# =========================
"""
Rodar API:
  uvicorn this_file_name:app --reload

Rodar Worker (em outro processo):
  from this_file_name import PollingWorker, SessionLocal
  PollingWorker(db_factory=SessionLocal).run_forever()
"""
