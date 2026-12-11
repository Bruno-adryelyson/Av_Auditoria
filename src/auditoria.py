"""Regras transparentes de auditoria aplicadas aos registros."""
from __future__ import annotations

import re
import pandas as pd

SQL_INJECTION_PATTERN = re.compile(
    r"(?:%27|%22|'\s*or\b|%20or%20|\bunion\b|\bselect\b|--|%3d)", re.IGNORECASE
)
PATH_TRAVERSAL_PATTERN = re.compile(r"(?:\.\./|%2e%2e|/etc/passwd)", re.IGNORECASE)


def classify_suspicious_routes(df: pd.DataFrame) -> pd.DataFrame:
    """Marca rotas com padrões de ataque conhecidos; não conclui que houve exploração."""
    result = df.copy()
    routes = result["route"].fillna("").astype(str)
    sql_match = routes.str.contains(SQL_INJECTION_PATTERN, na=False)
    traversal_match = routes.str.contains(PATH_TRAVERSAL_PATTERN, na=False)
    result["suspicion_type"] = ""
    result.loc[sql_match, "suspicion_type"] = "Possível SQL Injection"
    result.loc[traversal_match, "suspicion_type"] = "Possível Path Traversal"
    return result[result["suspicion_type"] != ""].copy()


def build_audit_flags(df: pd.DataFrame) -> pd.DataFrame:
    """Retorna os eventos sinalizados e a regra que motivou sua inclusão."""
    parts = []
    suspicious = classify_suspicious_routes(df)
    if not suspicious.empty:
        suspicious["audit_category"] = "Rota suspeita"
        suspicious["audit_reason"] = suspicious["suspicion_type"]
        suspicious["_source_index"] = suspicious.index
        parts.append(suspicious)

    rule_definitions = [
        (df["event"].eq("authentication_failed"), "Autenticação", "Falha de autenticação registrada"),
        (df["event"].eq("request_blocked") | df["status"].eq(403), "Acesso bloqueado", "Requisição bloqueada (HTTP 403)"),
        (df["event"].eq("rate_limit_exceeded") | df["status"].eq(429), "Limite de requisições", "Limite de requisições excedido (HTTP 429)"),
        (df["level"].eq("ERROR") | df["status"].ge(500), "Falha operacional", "Evento ERROR ou resposta HTTP 5xx"),
        (df["event"].eq("database_connection_timeout"), "Banco de dados", "Timeout de conexão com banco de dados"),
    ]
    for mask, category, reason in rule_definitions:
        selected = df[mask.fillna(False)].copy()
        if not selected.empty:
            selected["audit_category"] = category
            selected["audit_reason"] = reason
            selected["_source_index"] = selected.index
            parts.append(selected)

    if not parts:
        return pd.DataFrame(columns=list(df.columns) + ["audit_category", "audit_reason"])

    # Um evento pode corresponder a mais de uma regra; remove duplicação por índice.
    flagged = pd.concat(parts, ignore_index=True)
    flagged = flagged.drop_duplicates(subset=["_source_index", "audit_category"]).drop(columns=["_source_index"])
    return flagged.sort_values("timestamp", ascending=False).reset_index(drop=True)


def transaction_summary(df: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Resume o resultado observado por pedido (order_id)."""
    events = df[df["order_id"].notna()].copy() if "order_id" in df.columns else pd.DataFrame()
    if events.empty:
        return pd.DataFrame(), {"orders": 0, "completed": 0, "failed": 0, "rejected": 0, "incomplete": 0}

    grouped = events.groupby("order_id").agg(
        first_timestamp=("timestamp", "min"),
        last_timestamp=("timestamp", "max"),
        event_count=("event", "size"),
        events=("event", lambda values: ", ".join(values.astype(str))),
        order_value_max_event=("order_value", "max"),
    ).reset_index()

    grouped["outcome"] = "Incompleto / sem desfecho registrado"
    grouped.loc[grouped["events"].str.contains("purchase_completed", na=False), "outcome"] = "Concluído"
    grouped.loc[grouped["events"].str.contains("checkout_payment_failed", na=False), "outcome"] = "Falha no pagamento"
    grouped.loc[grouped["events"].str.contains("checkout_rejected", na=False), "outcome"] = "Rejeitado por estoque"

    counts = grouped["outcome"].value_counts()
    summary = {
        "orders": int(len(grouped)),
        "completed": int(counts.get("Concluído", 0)),
        "failed": int(counts.get("Falha no pagamento", 0)),
        "rejected": int(counts.get("Rejeitado por estoque", 0)),
        "incomplete": int(counts.get("Incompleto / sem desfecho registrado", 0)),
    }
    return grouped, summary


def data_quality_checks(df: pd.DataFrame) -> pd.DataFrame:
    """Executa verificações básicas de completude e consistência."""
    checks = []
    for column in ("timestamp", "level", "service", "status", "duration_ms", "event", "trace_id", "span_id"):
        missing = int(df[column].isna().sum()) if column in df else len(df)
        checks.append({"Verificação": f"Campos obrigatórios: {column}", "Resultado": missing,
                       "Situação": "OK" if missing == 0 else "Atenção", "Critério": "Esperado: nenhum valor ausente"})

    invalid_timestamps = int(df["timestamp"].isna().sum())
    negative_duration = int(df["duration_ms"].lt(0).sum())
    invalid_status = int((~df["status"].between(100, 599)).sum())
    duplicate_rows = int(df.duplicated().sum())
    for name, value, expected in [
        ("Data/hora inválida", invalid_timestamps, 0),
        ("Duração negativa", negative_duration, 0),
        ("Status HTTP fora da faixa 100–599", invalid_status, 0),
        ("Registros totalmente duplicados", duplicate_rows, 0),
    ]:
        checks.append({"Verificação": name, "Resultado": value,
                       "Situação": "OK" if value == expected else "Atenção",
                       "Critério": "Esperado: 0"})
    return pd.DataFrame(checks)
