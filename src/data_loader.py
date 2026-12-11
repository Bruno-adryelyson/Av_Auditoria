"""Leitura, validação e preparação do conjunto de logs."""
from __future__ import annotations

import gzip
import io
import json
from pathlib import Path
from typing import BinaryIO

import pandas as pd

REQUIRED_COLUMNS = [
    "timestamp", "level", "service", "environment", "host", "trace_id",
    "span_id", "client_ip", "country", "method", "route", "status",
    "duration_ms", "user_id", "event", "order_value", "user_agent", "dataset_id",
]


def _read_jsonl_bytes(content: bytes, filename: str = "logs.jsonl") -> pd.DataFrame:
    """Lê JSON Lines comprimido (.gz) ou texto (.jsonl) a partir de bytes."""
    if not content:
        raise ValueError("O arquivo enviado está vazio.")

    stream: BinaryIO
    if filename.lower().endswith(".gz") or content[:2] == b"\x1f\x8b":
        stream = gzip.GzipFile(fileobj=io.BytesIO(content), mode="rb")
    else:
        stream = io.BytesIO(content)

    records = []
    invalid_lines = 0
    with stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                records.append(json.loads(line.decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError):
                invalid_lines += 1

    if not records:
        raise ValueError("Nenhum registro JSON válido foi encontrado no arquivo.")

    df = pd.DataFrame.from_records(records)
    df.attrs["invalid_lines"] = invalid_lines
    df.attrs["source_name"] = filename
    return prepare_dataframe(df)


def load_logs_from_path(path: str | Path) -> pd.DataFrame:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Arquivo de logs não encontrado: {file_path}")
    return _read_jsonl_bytes(file_path.read_bytes(), file_path.name)


def load_logs_from_upload(content: bytes, filename: str) -> pd.DataFrame:
    return _read_jsonl_bytes(content, filename)


def prepare_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Padroniza tipos e adiciona colunas úteis sem alterar os campos originais."""
    result = df.copy()
    for column in REQUIRED_COLUMNS:
        if column not in result.columns:
            result[column] = pd.NA

    result["timestamp"] = pd.to_datetime(result["timestamp"], errors="coerce", utc=True, format="mixed")
    for column in ("status", "duration_ms", "order_value"):
        result[column] = pd.to_numeric(result[column], errors="coerce")

    for column in result.select_dtypes(include="object").columns:
        result[column] = result[column].astype("string")

    result["date"] = result["timestamp"].dt.date
    result["hour"] = result["timestamp"].dt.floor("h")
    result["status_class"] = result["status"].map(
        lambda value: f"{int(value) // 100}xx" if pd.notna(value) else "Indefinido"
    )
    result["duration_seconds"] = result["duration_ms"] / 1000
    return result
