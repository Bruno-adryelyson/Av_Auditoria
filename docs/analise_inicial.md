# Análise inicial do conjunto de logs

## Escopo e identificação

- Arquivo: `ecommerce_logs.jsonl.gz`
- Registros lidos: **100.000**
- Identificador do conjunto: `ds_ecb9770c4bfe`
- Ambiente registrado: `production`
- Início: **2026-12-07T00:00:00.107000+00:00**
- Fim: **2026-12-07T03:25:43.372000+00:00**
- Serviços: **7**

## Distribuição por severidade

| Nível | Eventos |
|---|---:|
| INFO | 92.395 |
| WARN | 6.078 |
| ERROR | 1.527 |

## Indicadores operacionais

- HTTP 5xx: **1.527**
- Latência p50: **78 ms**
- Latência p95: **550 ms**
- Latência p99: **1901.02 ms**
- Eventos com duração ≥ 1.000 ms: **1.394**
- Timeouts de conexão com banco: **173**
- Timeouts do gateway de pagamento: **381**
- Circuit breaker aberto: **119**

## Indicadores de segurança

- Falhas de autenticação: **1.653**
- Requisições bloqueadas: **2.221**
- Limites de requisição excedidos: **1.340**
- Rotas com padrão compatível com possível SQL Injection: **1.113**
- Rotas com padrão compatível com possível Path Traversal: **1.108**

As duas classes de rota suspeita devem ser tratadas como tentativas/sinais para investigação. No arquivo analisado, esses padrões aparecem em eventos bloqueados (HTTP 403); isso não demonstra exploração bem-sucedida.

## Fluxo de pedidos

- Pedidos distintos (`order_id`): **11.429**
- Concluídos: **10.786**
- Falha no pagamento: **500**
- Rejeitados por estoque: **142**
- Sem desfecho registrado: **1**
- Taxa de conclusão observada: **94.37%**

A taxa é calculada sobre pedidos identificados nesse arquivo, não sobre todas as sessões ou usuários do e-commerce.

## Verificações de qualidade

- Campos obrigatórios analisados sem valores ausentes após interpretação de datas: **sim**.
- Datas inválidas: **0**.
- Durações negativas: **0**.
- Códigos HTTP fora da faixa de 100 a 599: **0**.
- Linhas integralmente duplicadas: **0**.

## Conclusão preliminar

Os pontos que merecem prioridade na investigação são as requisições bloqueadas com padrões suspeitos nas rotas, o volume de falhas de autenticação e os erros relacionados ao checkout e ao gateway de pagamento. Também devem ser investigados os timeouts de conexão com banco e a ocorrência de circuito de proteção aberto.

Esta é uma análise baseada exclusivamente nos registros do conjunto. Ela não comprova invasão, indisponibilidade percebida pelo usuário, perda financeira ou comprometimento do banco de dados. Recomenda-se correlacionar os eventos por `trace_id`, horário, serviço, rota e `order_id`. além de validar as causas nos sistemas de origem.
