from __future__ import annotations

from pathlib import Path
import io

import pandas as pd
import plotly.express as px
import streamlit as st

from src.data_loader import load_logs_from_path, load_logs_from_upload
from src.auditoria import build_audit_flags, classify_suspicious_routes, data_quality_checks, transaction_summary
from src.metricas import calculate_kpis, event_timeline, service_metrics
from src.relatorio import generate_markdown_report

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATASET = BASE_DIR / "data" / "ecommerce_logs.jsonl.gz"

st.set_page_config(
    page_title="LogLab | Auditoria de Logs",
    page_icon="📋",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
:root { --ll-navy: #17324d; --ll-blue: #255b83; --ll-muted: #667085; }
.block-container { padding-top: 1.5rem; padding-bottom: 2.5rem; }
[data-testid="stSidebar"] { background: #f4f7fa; }
[data-testid="stMetric"] { background: #f7f9fc; border: 1px solid #e1e7ef; padding: 14px 16px; border-radius: 9px; }
[data-testid="stMetricLabel"] p { color: #526274; font-size: .88rem; }
[data-testid="stMetricValue"] { color: #17324d; }
.ll-subtitle { color: #667085; font-size: .95rem; margin-top: -.55rem; }
.ll-note { background: #f2f6fa; border-left: 4px solid #477da5; padding: .75rem 1rem; border-radius: 4px; color: #344054; }
.ll-section { color: #17324d; font-weight: 650; }
footer { visibility: hidden; }
</style>
""", unsafe_allow_html=True)


@st.cache_data(show_spinner="Lendo e preparando os registros...")
def cached_load_default(path_string: str) -> pd.DataFrame:
    return load_logs_from_path(path_string)


@st.cache_data(show_spinner="Lendo o arquivo enviado...")
def cached_load_upload(content: bytes, filename: str) -> pd.DataFrame:
    return load_logs_from_upload(content, filename)


def format_int(value: int | float) -> str:
    return f"{int(value):,}".replace(",", ".")


def make_filters(data: pd.DataFrame) -> pd.DataFrame:
    st.sidebar.header("Filtros da análise")
    services = sorted(data["service"].dropna().astype(str).unique().tolist())
    levels = sorted(data["level"].dropna().astype(str).unique().tolist())
    countries = sorted(data["country"].dropna().astype(str).unique().tolist())
    selected_services = st.sidebar.multiselect("Serviços", services, default=services)
    selected_levels = st.sidebar.multiselect("Severidade", levels, default=levels)
    selected_countries = st.sidebar.multiselect("País", countries, default=countries)

    valid_dates = data["timestamp"].dropna()
    if not valid_dates.empty:
        min_date, max_date = valid_dates.min().date(), valid_dates.max().date()
        chosen_dates = st.sidebar.date_input("Período (UTC)", value=(min_date, max_date), min_value=min_date, max_value=max_date)
    else:
        chosen_dates = ()

    search = st.sidebar.text_input("Buscar em IP, rota, evento ou trace ID", placeholder="Ex.: /auth/login")

    filtered = data[
        data["service"].astype(str).isin(selected_services)
        & data["level"].astype(str).isin(selected_levels)
        & data["country"].astype(str).isin(selected_countries)
    ].copy()
    if isinstance(chosen_dates, (tuple, list)) and len(chosen_dates) == 2:
        start_date, end_date = chosen_dates
        filtered = filtered[filtered["timestamp"].dt.date.between(start_date, end_date)]
    elif isinstance(chosen_dates, (tuple, list)) and len(chosen_dates) == 1:
        filtered = filtered[filtered["timestamp"].dt.date.eq(chosen_dates[0])]
    if search.strip():
        search_columns = ["client_ip", "route", "event", "trace_id", "user_id", "order_id"]
        mask = pd.Series(False, index=filtered.index)
        for column in search_columns:
            if column in filtered.columns:
                mask |= filtered[column].astype("string").str.contains(search.strip(), case=False, na=False, regex=False)
        filtered = filtered[mask]
    st.sidebar.caption(f"{format_int(len(filtered))} de {format_int(len(data))} eventos no recorte")
    return filtered


def show_overview(data: pd.DataFrame, source_name: str) -> None:
    st.subheader("Visão geral da auditoria")
    st.markdown("<p class='ll-subtitle'>Indicadores calculados diretamente a partir dos eventos selecionados.</p>", unsafe_allow_html=True)
    kpis = calculate_kpis(data)
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Eventos analisados", format_int(kpis["total_events"]))
    c2.metric("Eventos ERROR", format_int(kpis["errors"]))
    c3.metric("Eventos WARN", format_int(kpis["warnings"]))
    c4.metric("Serviços", format_int(kpis["services"]))
    c5.metric("Latência p95", f"{kpis['p95_ms']:.0f} ms")

    if data.empty:
        st.warning("Nenhum evento corresponde aos filtros selecionados.")
        return

    left, right = st.columns(2)
    with left:
        st.markdown("#### Eventos por severidade")
        levels_df = data["level"].value_counts().rename_axis("Severidade").reset_index(name="Quantidade")
        fig = px.bar(levels_df, x="Severidade", y="Quantidade", color="Severidade", text_auto=True)
        fig.update_layout(showlegend=False, margin=dict(l=10, r=10, t=20, b=10), yaxis_title="Eventos")
        st.plotly_chart(fig, use_container_width=True)
    with right:
        st.markdown("#### Volume de eventos ao longo do tempo")
        timeline = event_timeline(data, "10min")
        fig = px.line(timeline, x="horario", y="eventos", markers=False)
        fig.update_layout(margin=dict(l=10, r=10, t=20, b=10), xaxis_title="Horário (UTC)", yaxis_title="Eventos / 10 min")
        st.plotly_chart(fig, use_container_width=True)

    left, right = st.columns(2)
    with left:
        st.markdown("#### Eventos por serviço")
        service_counts = data["service"].value_counts().rename_axis("Serviço").reset_index(name="Quantidade")
        fig = px.bar(service_counts, x="Quantidade", y="Serviço", orientation="h", text_auto=True)
        fig.update_layout(yaxis={"categoryorder": "total ascending"}, margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig, use_container_width=True)
    with right:
        st.markdown("#### Distribuição dos códigos HTTP")
        status_counts = data["status"].value_counts().sort_index().rename_axis("HTTP").reset_index(name="Quantidade")
        status_counts["HTTP"] = status_counts["HTTP"].astype("Int64").astype(str)
        fig = px.bar(status_counts, x="HTTP", y="Quantidade", text_auto=True)
        fig.update_layout(margin=dict(l=10, r=10, t=20, b=10), xaxis_title="Código HTTP")
        st.plotly_chart(fig, use_container_width=True)

    st.markdown("#### Indicadores por serviço")
    metrics = service_metrics(data).round(2)
    st.dataframe(metrics, use_container_width=True, hide_index=True)


def show_security(data: pd.DataFrame) -> None:
    st.subheader("Auditoria de segurança")
    st.markdown("<p class='ll-subtitle'>Sinais de autenticação, bloqueios e padrões suspeitos encontrados nas rotas.</p>", unsafe_allow_html=True)
    suspicious = classify_suspicious_routes(data)
    auth = int(data["event"].eq("authentication_failed").sum())
    blocked = int(data["event"].eq("request_blocked").sum())
    rate = int(data["event"].eq("rate_limit_exceeded").sum())
    a, b, c, d = st.columns(4)
    a.metric("Falhas de autenticação", format_int(auth))
    b.metric("Requisições bloqueadas", format_int(blocked))
    c.metric("Limites excedidos", format_int(rate))
    d.metric("Rotas suspeitas", format_int(len(suspicious)))

    st.markdown("#### Classificação heurística de rotas")
    if suspicious.empty:
        st.info("Nenhuma rota com os padrões configurados foi encontrada no recorte.")
    else:
        route_summary = suspicious.groupby("suspicion_type").size().rename("Ocorrências").reset_index()
        fig = px.bar(route_summary, x="suspicion_type", y="Ocorrências", text_auto=True)
        fig.update_layout(xaxis_title="Tipo de sinal", margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig, use_container_width=True)
        display_cols = ["timestamp", "client_ip", "country", "service", "route", "status", "event", "suspicion_type", "trace_id"]
        st.dataframe(suspicious[display_cols].sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)
        st.download_button("Baixar rotas suspeitas (CSV)", suspicious[display_cols].to_csv(index=False).encode("utf-8-sig"),
                           file_name="rotas_suspeitas.csv", mime="text/csv")

    st.markdown("#### Principais origens por evento de segurança")
    security_events = data[data["event"].isin(["authentication_failed", "request_blocked", "rate_limit_exceeded"])]
    if security_events.empty:
        st.info("Não há eventos de segurança no recorte.")
    else:
        origins = (security_events.groupby(["client_ip", "event"]).size().rename("ocorrencias")
                   .reset_index().sort_values("ocorrencias", ascending=False).head(20))
        st.dataframe(origins, use_container_width=True, hide_index=True)

    st.markdown("<div class='ll-note'><strong>Interpretação:</strong> os padrões de rota são indicadores para investigação. O bloqueio HTTP 403 indica que a requisição foi negada no registro observado; não é, isoladamente, evidência de invasão bem-sucedida.</div>", unsafe_allow_html=True)


def show_operations(data: pd.DataFrame) -> None:
    st.subheader("Auditoria operacional e desempenho")
    errors = data[(data["level"].eq("ERROR")) | data["status"].ge(500)]
    db_timeouts = data[data["event"].eq("database_connection_timeout")]
    slow_limit = st.slider("Considerar evento lento a partir de (ms)", min_value=100, max_value=5000, value=1000, step=100)
    slow = data[data["duration_ms"].ge(slow_limit)]
    a, b, c, d = st.columns(4)
    a.metric("Eventos ERROR / HTTP 5xx", format_int(len(errors)))
    b.metric("Timeouts de banco", format_int(len(db_timeouts)))
    c.metric(f"Eventos ≥ {slow_limit} ms", format_int(len(slow)))
    d.metric("Latência mediana", f"{data['duration_ms'].median():.0f} ms" if not data.empty else "—")
    if not errors.empty:
        st.markdown("#### Falhas por serviço e tipo")
        error_counts = errors.groupby(["service", "event"]).size().rename("ocorrencias").reset_index()
        fig = px.bar(error_counts, x="service", y="ocorrencias", color="event", barmode="stack")
        fig.update_layout(xaxis_title="Serviço", yaxis_title="Eventos", margin=dict(l=10, r=10, t=20, b=10))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Nenhum evento de falha foi encontrado no recorte.")

    if not data.empty:
        quantiles = data["duration_ms"].quantile([.50, .90, .95, .99]).rename_axis("Percentil").reset_index(name="Duração (ms)")
        quantiles["Percentil"] = quantiles["Percentil"].map({.5: "p50", .9: "p90", .95: "p95", .99: "p99"})
        st.markdown("#### Distribuição da latência")
        st.dataframe(quantiles.round(2), use_container_width=True, hide_index=True)
    st.markdown("#### Eventos lentos")
    if slow.empty:
        st.info("Nenhum evento atingiu o limite selecionado.")
    else:
        cols = ["timestamp", "service", "host", "route", "status", "duration_ms", "event", "trace_id"]
        st.dataframe(slow[cols].sort_values("duration_ms", ascending=False).head(100), use_container_width=True, hide_index=True)


def show_transactions(data: pd.DataFrame) -> None:
    st.subheader("Auditoria do fluxo de pedidos")
    orders, summary = transaction_summary(data)
    if not summary["orders"]:
        st.info("Não há pedidos identificados (order_id) no recorte.")
        return
    completion_rate = summary["completed"] / summary["orders"] * 100
    a, b, c, d, e = st.columns(5)
    a.metric("Pedidos identificados", format_int(summary["orders"]))
    b.metric("Concluídos", format_int(summary["completed"]))
    c.metric("Falha pagamento", format_int(summary["failed"]))
    d.metric("Rejeitados", format_int(summary["rejected"]))
    e.metric("Taxa de conclusão", f"{completion_rate:.2f}%")

    st.markdown("#### Resultado por pedido")
    outcome_counts = orders["outcome"].value_counts().rename_axis("Resultado").reset_index(name="Pedidos")
    fig = px.bar(outcome_counts, x="Resultado", y="Pedidos", color="Resultado", text_auto=True)
    fig.update_layout(showlegend=False, margin=dict(l=10, r=10, t=20, b=10))
    st.plotly_chart(fig, use_container_width=True)
    st.dataframe(orders.sort_values("first_timestamp", ascending=False), use_container_width=True, hide_index=True)
    st.download_button("Baixar auditoria de pedidos (CSV)", orders.to_csv(index=False).encode("utf-8-sig"),
                       file_name="auditoria_pedidos.csv", mime="text/csv")
    st.caption("A taxa é calculada sobre os order_id encontrados no recorte. Pedidos sem evento final são classificados como incompletos.")


def show_data_quality(data: pd.DataFrame, raw: pd.DataFrame) -> None:
    st.subheader("Qualidade e integridade dos dados")
    st.markdown("<p class='ll-subtitle'>Verificações estruturais do arquivo e disponibilidade dos campos.</p>", unsafe_allow_html=True)
    checks = data_quality_checks(raw)
    st.dataframe(checks, use_container_width=True, hide_index=True)
    st.markdown("#### Completude dos campos")
    missing = raw.isna().sum().rename("Valores ausentes").reset_index().rename(columns={"index": "Campo"})
    missing = missing[missing["Valores ausentes"] > 0].sort_values("Valores ausentes", ascending=False)
    if missing.empty:
        st.success("Nenhum campo ausente foi detectado na estrutura do arquivo.")
    else:
        st.dataframe(missing, use_container_width=True, hide_index=True)
    st.caption("Campos como order_id e parent_span_id são opcionais no conjunto analisado; ausência nesses campos não significa necessariamente erro.")


def show_records(data: pd.DataFrame) -> None:
    st.subheader("Consulta aos registros")
    st.markdown("<p class='ll-subtitle'>Visualize e exporte os eventos após aplicar os filtros da barra lateral.</p>", unsafe_allow_html=True)
    if data.empty:
        st.info("Nenhum registro para exibir.")
        return
    limit = st.selectbox("Quantidade exibida", [50, 100, 250, 500, 1000], index=1)
    ordered = data.sort_values("timestamp", ascending=False)
    st.dataframe(ordered.head(limit), use_container_width=True, hide_index=True)
    st.download_button("Exportar eventos filtrados (CSV)", ordered.to_csv(index=False).encode("utf-8-sig"),
                       file_name="eventos_filtrados.csv", mime="text/csv")


def main() -> None:
    st.title("LogLab – Dashboard de Auditoria de Logs")
    st.markdown("<p class='ll-subtitle'>Ferramenta acadêmica para análise de segurança, disponibilidade, desempenho e transações de e-commerce.</p>", unsafe_allow_html=True)

    st.sidebar.title("LogLab")
    st.sidebar.caption("Laboratório de auditoria e observabilidade")
    st.sidebar.markdown("---")
    uploaded = st.sidebar.file_uploader("Carregar outro arquivo JSONL / GZ", type=["jsonl", "gz"])
    try:
        if uploaded is not None:
            raw_data = cached_load_upload(uploaded.getvalue(), uploaded.name)
            source_name = uploaded.name
        else:
            raw_data = cached_load_default(str(DEFAULT_DATASET))
            source_name = DEFAULT_DATASET.name
    except Exception as exc:
        st.error(f"Não foi possível carregar o conjunto de logs: {exc}")
        st.info("Envie um arquivo .jsonl ou .jsonl.gz válido pela barra lateral.")
        st.stop()

    invalid_lines = int(raw_data.attrs.get("invalid_lines", 0))
    st.sidebar.success(f"Arquivo carregado: {format_int(len(raw_data))} eventos")
    st.sidebar.caption(f"Fonte: {source_name}")
    if invalid_lines:
        st.sidebar.warning(f"Linhas inválidas ignoradas: {invalid_lines}")

    raw_for_quality = raw_data.copy()
    filtered = make_filters(raw_data)
    page = st.sidebar.radio("Seções", [
        "Visão geral", "Segurança", "Operação e desempenho", "Pedidos e pagamentos",
        "Qualidade dos dados", "Registros", "Relatório"
    ])

    if page == "Visão geral":
        show_overview(filtered, source_name)
    elif page == "Segurança":
        show_security(filtered)
    elif page == "Operação e desempenho":
        show_operations(filtered)
    elif page == "Pedidos e pagamentos":
        show_transactions(filtered)
    elif page == "Qualidade dos dados":
        show_data_quality(filtered, raw_for_quality)
    elif page == "Registros":
        show_records(filtered)
    elif page == "Relatório":
        st.subheader("Relatório de auditoria")
        report = generate_markdown_report(filtered, source_name)
        st.markdown("O relatório abaixo é gerado automaticamente com base no recorte atual e pode ser baixado em Markdown.")
        st.download_button("Baixar relatório (.md)", report, file_name="relatorio_auditoria_loglab.md", mime="text/markdown")
        flagged = build_audit_flags(filtered)
        if not flagged.empty:
            st.download_button("Baixar eventos sinalizados (.csv)", flagged.to_csv(index=False).encode("utf-8-sig"),
                               file_name="eventos_sinalizados.csv", mime="text/csv")
        with st.expander("Visualizar relatório"):
            st.markdown(report)
        st.markdown("#### Eventos sinalizados pelas regras de auditoria")
        st.caption("Um mesmo evento pode aparecer em mais de uma categoria quando corresponde a mais de uma regra.")
        if flagged.empty:
            st.info("Nenhum evento sinalizado no recorte.")
        else:
            st.dataframe(flagged.head(300), use_container_width=True, hide_index=True)

    st.markdown("---")
    st.caption("LogLab | Projeto acadêmico de análise de logs. Os resultados são indicadores para investigação e não substituem validação técnica nos sistemas de origem.")


if __name__ == "__main__":
    main()
