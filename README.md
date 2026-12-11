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

## Tecnologias

- Python 3.10 ou superior
- Streamlit
- Pandas
- Plotly

## Estrutura de pastas

```text
loglab-auditoria/
├── app.py
├── requirements.txt
├── run.bat
├── README.md
├── .gitignore
├── data/
│   └── ecommerce_logs.jsonl.gz
├── docs/
│   ├── metodologia.md
│   └── analise_inicial.md
├── src/
│   ├── __init__.py
│   ├── data_loader.py
│   ├── auditoria.py
│   ├── metricas.py
│   └── relatorio.py
└── tests/
    └── test_auditoria.py
```

## Como executar no Windows 10/11

### Opção 1 — execução automática

1. Extraia/clique na pasta do projeto.
2. Certifique-se de que o Python 3.10+ está instalado e disponível no PATH.
3. Dê dois cliques em `run.bat`.
4. O script cria o ambiente virtual, instala as dependências e inicia o Streamlit.
5. Abra o endereço local exibido no terminal (normalmente `http://localhost:8501`).

### Opção 2 — PowerShell / terminal do VS Code

Abra o terminal dentro da pasta `loglab-auditoria` e execute:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

Se o PowerShell bloquear a ativação do ambiente virtual, execute os comandos abaixo apenas na sessão atual do terminal e tente ativar novamente:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Execução em Linux/macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

## Como utilizar

1. Inicie o aplicativo.
2. O conjunto de dados incluído em `data/ecommerce_logs.jsonl.gz` será carregado automaticamente.
3. Use a barra lateral para filtrar período, serviços, severidades e países.
4. Navegue pelas seções: Visão geral, Segurança, Operação e desempenho, Pedidos e pagamentos, Qualidade dos dados, Registros e Relatório.
5. Na seção **Relatório**, baixe o parecer em Markdown e, quando houver registros sinalizados, o CSV das evidências.
6. Para analisar outro conjunto, utilize **Carregar outro arquivo JSONL / GZ** na barra lateral.

## Testes

Na pasta raiz do projeto, execute:

```powershell
python -m unittest discover -s tests -v
```

## Regras de auditoria e interpretação

As regras estão documentadas em [`docs/metodologia.md`](docs/metodologia.md). As classificações de SQL Injection e Path Traversal são heurísticas textuais aplicadas às rotas. Elas identificam padrões que merecem análise, mas não provam que uma exploração foi bem-sucedida. Da mesma forma, uma resposta HTTP 403 é um registro de bloqueio, não evidência de comprometimento.

## Observações sobre o conjunto fornecido

O arquivo incluído contém registros de laboratório de um e-commerce. A aplicação não acessa diretamente um banco de dados SQL: ela audita os logs fornecidos. Para uma auditoria de banco de dados propriamente dita, seriam necessários o banco ou seus metadados e, conforme o escopo, logs nativos do SGBD.

As faixas de IP presentes no conjunto incluem blocos reservados para documentação/testes. Portanto, não devem ser usadas para atribuir atividade a pessoas ou organizações reais.

## Publicar no GitHub

Crie um repositório vazio no GitHub. Na pasta do projeto, execute:

```powershell
git init
git add .
git commit -m "Projeto inicial LogLab - auditoria de logs"
git branch -M main
git remote add origin https://github.com/SEU-USUARIO/loglab-auditoria.git
git push -u origin main
```

Substitua a URL pelo endereço do seu repositório. O conjunto compactado está incluído na pasta `data` para que o projeto possa ser executado após o clone.
