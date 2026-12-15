# LogLab — Painel de Auditoria de Logs

## 1. Sobre o projeto

O **LogLab** é uma aplicação acadêmica desenvolvida em Python, utilizando Streamlit, com o objetivo de realizar auditoria e análise de registros (*logs*) de um sistema de e-commerce.

A ferramenta permite investigar eventos relacionados à segurança, disponibilidade, desempenho e fluxo de pedidos por meio de um dashboard interativo.

O sistema utiliza arquivos estruturados no formato JSON Lines (`.jsonl`) ou JSON Lines compactados com Gzip (`.jsonl.gz`), permitindo visualizar indicadores, aplicar filtros, identificar comportamentos suspeitos e gerar relatórios de auditoria.

## 2. Objetivos

- Analisar registros de eventos de um sistema de e-commerce.
- Identificar possíveis falhas operacionais e de segurança.
- Monitorar indicadores de disponibilidade e desempenho.
- Investigar eventos de autenticação e requisições HTTP.
- Identificar possíveis comportamentos suspeitos nos registros.
- Analisar o fluxo de processamento de pedidos e pagamentos.
- Gerar informações que auxiliem no processo de auditoria.

## 3. Funcionalidades

- Leitura de arquivos JSONL e JSONL compactados com Gzip.
- Carregamento de novos arquivos pela barra lateral.
- Filtros por período, serviço, severidade e país.
- Pesquisa textual nos registros.
- Indicadores gerais de eventos, erros, alertas, serviços e latência p95.
- Gráficos por severidade, serviço, código HTTP e evolução temporal.
- Sinalização heurística de possíveis padrões de SQL Injection e Path Traversal.
- Análise de autenticação, requisições bloqueadas e limite de requisições.
- Identificação de erros HTTP 5xx, timeouts e eventos lentos.
- Reconstrução do fluxo de pedidos utilizando o identificador `order_id`.
- Verificações básicas de qualidade e integridade dos dados.
- Exportação de eventos filtrados, eventos sinalizados e dados de pedidos.
- Geração de relatório de auditoria em Markdown.

## 4. Comandos de execução

### Clonar o repositório

```bash
git clone https://github.com/Bruno-adryelyson/Av_Auditoria.git
```

### Acessar a pasta do projeto

```bash
cd Av_Auditoria
```

### Criar o ambiente virtual

```bash
python -m venv .venv
```

### Ativar o ambiente virtual (Windows)

```powershell
.\.venv\Scripts\Activate.ps1
```

### Instalar as dependências

```bash
python -m pip install -r requirements.txt
```

### Executar o dashboard

```bash
python -m streamlit run app.py
```

Após a execução, acesse o endereço disponibilizado pelo Streamlit, normalmente:

```text
http://localhost:8501
```

## 5. Arquivo analisado

Para a realização da auditoria inicial, foi utilizado o seguinte conjunto de dados:

- **Arquivo:** `ecommerce_logs.jsonl.gz`
- **Localização:** `data/ecommerce_logs.jsonl.gz`
- **Formato:** JSON Lines compactado com Gzip (`.jsonl.gz`).
- **Volume:** 100.000 eventos registrados.

O conjunto de dados foi utilizado para realizar as análises de segurança, disponibilidade, desempenho e fluxo de pedidos apresentadas no dashboard.

**Nota:** os padrões suspeitos identificados pelo sistema são considerados indícios para investigação, não representando, isoladamente, a confirmação de um incidente de segurança.

