"""Geração de relatório textual reproduzível a partir dos filtros atuais."""
from __future__ import annotations

from datetime import datetime, timezone
import pandas as pd

from .auditoria import classify_suspicious_routes, transaction_summary
from .metricas import calculate_kpis


def generate_markdown_report(df: pd.DataFrame, source_name: str = "ecommerce_logs.jsonl.gz") -> str:
    kpis = calculate_kpis(df)
    suspicious = classify_suspicious_routes(df)
    transactions, tx = transaction_summary(df)
    auth = int(df["event"].eq("authentication_failed").sum())
    blocked = int(df["event"].eq("request_blocked").sum())
    rate_limit = int(df["event"].eq("rate_limit_exceeded").sum())
    server_errors = int(df["status"].ge(500).sum())
    db_timeouts = int(df["event"].eq("database_connection_timeout").sum())
    p95 = kpis["p95_ms"]
    conversion = (tx["completed"] / tx["orders"] * 100) if tx["orders"] else 0

    lines = [
        "# Relatório de Auditoria de Logs – LogLab", "",
        f"**Arquivo analisado:** `{source_name}`  ",
        f"**Gerado em:** {datetime.now(timezone.utc).strftime('%d/%m/%Y %H:%M UTC')}  ",
        f"**Quantidade de eventos no recorte:** {kpis['total_events']:,}".replace(",", "."), "",
        "> Este relatório apresenta evidências observadas nos logs. Um evento suspeito é um indicador para investigação, não prova isolada de exploração ou comprometimento.", "",
        "## 1. Visão geral", "",
        f"- Eventos analisados: **{kpis['total_events']:,}**".replace(",", "."),
        f"- Serviços identificados: **{kpis['services']}**",
        f"- Eventos ERROR: **{kpis['errors']:,}** ({kpis['error_rate']:.2f}%)".replace(",", "."),
        f"- Eventos WARN: **{kpis['warnings']:,}**",
        f"- Latência p95: **{p95:.1f} ms**",
        f"- Eventos com duração igual ou superior a 1.000 ms: **{kpis['slow_events']:,}**", "",
        "## 2. Segurança e controle de acesso", "",
        f"- Falhas de autenticação: **{auth:,}**",
        f"- Requisições bloqueadas: **{blocked:,}**",
        f"- Limites de requisição excedidos: **{rate_limit:,}**",
        f"- Rotas com padrões compatíveis com tentativas de SQL Injection ou Path Traversal: **{len(suspicious):,}**", "",
        "## 3. Disponibilidade e operação", "",
        f"- Respostas HTTP 5xx: **{server_errors:,}**",
        f"- Timeouts de conexão com banco de dados: **{db_timeouts:,}**", "",
        "## 4. Fluxo de pedidos", "",
        f"- Pedidos com identificador: **{tx['orders']:,}**",
        f"- Concluídos: **{tx['completed']:,}**",
        f"- Falha no pagamento: **{tx['failed']:,}**",
        f"- Rejeitados por estoque: **{tx['rejected']:,}**",
        f"- Sem desfecho registrado: **{tx['incomplete']:,}**",
        f"- Conclusão observada sobre pedidos identificados: **{conversion:.2f}%**", "",
        "## 5. Recomendações", "",
        "1. Correlacionar os eventos de segurança por IP, rota, usuário, horário e `trace_id`, respeitando a política de privacidade.",
        "2. Investigar as rotas sinalizadas e confirmar nos componentes de aplicação/WAF se os bloqueios foram efetivos.",
        "3. Verificar a causa dos HTTP 5xx, timeouts e eventos de conexão com banco de dados.",
        "4. Revisar o fluxo de compensação de pedidos com falha de pagamento e reserva/liberação de estoque.",
        "5. Definir alertas para aumento de falhas, latência p95 e concentração de tentativas por origem.", "",
        "## 6. Limitações", "",
        "- A análise foi feita somente sobre os campos existentes no arquivo de logs; não houve conexão direta com o banco de dados transacional.",
        "- As regras de detecção são heurísticas baseadas em nomes de eventos, status HTTP e padrões textuais de rota.",
        "- Os logs não permitem, isoladamente, atribuir autoria, comprovar exploração bem-sucedida ou determinar impacto financeiro real.",
        "- A taxa de conclusão é calculada sobre identificadores de pedido presentes no recorte analisado.", "",
        "---", "Relatório gerado pelo **LogLab – Dashboard de Auditoria de Logs**.",
    ]
    return "\n".join(lines)
