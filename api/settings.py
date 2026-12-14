from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

TTL_DAYS = 30                         # ownership re-check interval (spec section 10)
ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Settings:
    auth_mode: str = "fixture"            # "fixture" (X-User-Id header) | "jwt" (Supabase HS256)
    jwt_secret: str = ""
    rate_per_min: int = 60                # spec section 8: 60 req/min per user
    audits_per_hour: int = 5              # spec section 8: 5 audits/hr per user
    probes_enabled: bool = True           # PROBES_ENABLED kill switch (spec section 10)
    ml_train_enabled: bool = True         # POST /ml/train; off by default when auth is real
    models_dir: Path = ROOT / "models"
    data_dir: Path = ROOT / "data"
    clock: Callable[[], float] = field(default=time.time)

    @classmethod
    def from_env(cls) -> Settings:
        mode = os.getenv("AUTH_MODE", "fixture")
        return cls(auth_mode=mode,
                   ml_train_enabled=os.getenv("ML_TRAIN_ENABLED",
                                              "true" if mode == "fixture" else "false") == "true",
                   jwt_secret=os.getenv("SUPABASE_JWT_SECRET", ""),
                   probes_enabled=os.getenv("PROBES_ENABLED", "true").lower() != "false")
