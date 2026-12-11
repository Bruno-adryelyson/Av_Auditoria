# auditoria do LogLab

## 1. Escopo

A análise utiliza exclusivamente os eventos disponíveis no arquivo JSON Lines. Cada linha é interpretada como um evento com data/hora, severidade, serviço, endereço IP de cliente, rota, código HTTP, duração, tipo de evento e, quando disponível, identificador de pedido.

O aplicativo não realiza conexão com o banco de dados de produção nem modifica dados. Seu papel é organizar e interpretar os registros fornecidos.

## 2. Segurança

| Regra | Critério aplicado | Interpretação |
|---|---|---|
| Falha de autenticação | `event = authentication_failed` | Tentativa de autenticação não concluída |
| Requisição bloqueada | `event = request_blocked` ou HTTP 403 | Requisição registrada como bloqueada |
| Limite excedido | `event = rate_limit_exceeded` ou HTTP 429 | Controle de taxa acionado |
| Possível SQL Injection | Rota contém padrões como `%27`, `' OR`, `%20OR%20`, `UNION`, `SELECT`, `--` ou `%3d` | Padrão textual compatível com tentativa de injeção; exige validação adicional |
| Possível Path Traversal | Rota contém `../`, `%2e%2e` ou `/etc/passwd` | Padrão textual compatível com tentativa de navegação indevida em diretórios |

As duas últimas regras são heurísticas. A presença de um padrão não comprova execução de consulta, leitura de arquivo ou comprometimento.

## 3. Operação e disponibilidade

- Eventos com severidade `ERROR` ou status HTTP igual ou superior a 500 são apresentados como falhas operacionais.
- Eventos `database_connection_timeout` são destacados separadamente.
- Latência p50, p90, p95 e p99 é calculada sobre `duration_ms`.
- A contagem de eventos lentos usa um limite ajustável na tela, com valor inicial de 1.000 ms.

## 4. Pedidos e pagamentos

Os registros são agrupados por `order_id`. O resultado do pedido é classificado pela presença dos eventos:

- `purchase_completed`: concluído.
- `checkout_payment_failed`: falha no pagamento.
- `checkout_rejected`: rejeitado por estoque.
- Nenhum dos eventos anteriores: incompleto/sem desfecho registrado no arquivo.

A taxa de conclusão é calculada dividindo os pedidos concluídos pelo total de `order_id` distintos encontrados no recorte. Ela representa somente o recorte de logs analisado.

## 5. Qualidade dos dados

São verificadas ausências em campos essenciais, data/hora inválida, duração negativa, código HTTP fora da faixa 100–599 e linhas totalmente duplicadas. Campos como `order_id` e `parent_span_id` podem ser opcionais em determinados tipos de evento.

## 6. Limitações e cautelas

1. Logs não substituem auditoria direta de permissões, estrutura, integridade e alterações do banco de dados.
2. O status HTTP e o nível de severidade devem ser interpretados em conjunto com o evento, serviço e rastreamento (`trace_id`).
3. Não se atribui autoria ou localização real a partir dos endereços IP do arquivo.
4. O resultado é uma triagem técnica: incidentes relevantes devem ser confirmados nas fontes originais e com a equipe responsável.
