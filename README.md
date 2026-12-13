# LogLab — Dashboard de Auditoria de Logs

Projeto acadêmico em Python para analisar registros de um sistema de e-commerce. O dashboard permite explorar eventos de segurança, disponibilidade, desempenho e fluxo de pedidos a partir de arquivos JSON Lines (`.jsonl` ou `.jsonl.gz`).

## Funcionalidades

- Leitura de arquivos JSONL e JSONL compactados com Gzip.
- Filtros por período, serviço, severidade, país e busca textual.
- Indicadores gerais: volume de eventos, erros, alertas, serviços e latência p95.
- Gráficos por severidade, serviço, código HTTP e evolução temporal.
- Sinalização heurística de possíveis padrões de SQL Injection e Path Traversal nas rotas.
- Análise de autenticação, requisições bloqueadas e limite de requisições.
- Indicadores operacionais: erros HTTP 5xx, timeouts e eventos lentos.
- Reconstrução resumida do fluxo dos pedidos pelo `order_id`.
- Verificações básicas de qualidade e integridade dos dados.
- Exportação de eventos filtrados, eventos sinalizados, pedidos e relatório Markdown.
- Opção para carregar outro arquivo JSONL pela barra lateral.


chave:20231035000319


