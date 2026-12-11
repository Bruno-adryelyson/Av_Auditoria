"""Cálculo de indicadores do dashboard."""
from __future__ import annotations

import pandas as pd


def calculate_kpis(df: pd.DataFrame) -> dict:
    total = len(df)
    errors = int(df["level"].eq("ERROR").sum())
    warnings = int(df["level"].eq("WARN").sum())
    services = int(df["service"].nunique())
    p95 = float(df["duration_ms"].quantile(0.95)) if total else 0.0
    slow = int(df["duration_ms"].ge(1000).sum())
    return {
        "total_events": total,
        "errors": errors,
        "warnings": warnings,
        "services": services,
        "p95_ms": p95,
        "slow_events": slow,
        "error_rate": (errors / total * 100) if total else 0.0,
    }


def service_metrics(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame()
    result = df.groupby("service").agg(
        eventos=("event", "size"),
        erros=("level", lambda s: int(s.eq("ERROR").sum())),
        alertas=("level", lambda s: int(s.eq("WARN").sum())),
        duracao_media_ms=("duration_ms", "mean"),
        p95_ms=("duration_ms", lambda s: s.quantile(0.95)),
    ).reset_index()
    return result.sort_values("eventos", ascending=False)


def event_timeline(df: pd.DataFrame, frequency: str = "10min") -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["horario", "eventos"])
    return (df.set_index("timestamp").resample(frequency).size()
            .rename("eventos").reset_index().rename(columns={"timestamp": "horario"}))
