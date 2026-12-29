# Registo de decisões

Cada mudança de decisão fica aqui com a data e o motivo. É material para a secção de Limitações do artigo.

## 2026-12-19 — Finais de linha dos scripts `.sh`

- **Problema:** no Windows, o Git converte os ficheiros para CRLF ao fazer checkout. O bash lê `set -euo pipefail\r` e falha (`set: pipefail: invalid option name`). O `gen_ca.sh` não gerava os certificados e os 11 testes do Nginx davam erro.
- **Decisão:** criar o `.gitattributes` com `*.sh text eol=lf`, para os `.sh` ficarem sempre em LF, seja qual for o sistema.
- **Efeito:** passam os 24 testes originais. Os certificados voltam a ser gerados em `lab/nginx/certs/`, e o parser Nginx encontra-os aí (procura primeiro junto do caso e depois em `lab/nginx/`). Assim, a TLS-003 e a TLS-004 voltam a ser avaliadas no `run_confaudit.py`.

## 2026-12-19 — Lista da SSH-007 fechada com `ssh -Q mac`

- **Problema:** o `ssh -Q mac` do OpenSSH 9.2p1 do laboratório (`results/ssh_supported_mac.txt`) também aceita as variantes *encrypt-then-MAC* dos mesmos MACs fracos: `hmac-md5-etm@openssh.com`, `hmac-md5-96-etm@openssh.com` e `hmac-sha1-96-etm@openssh.com`. A regra não as apanhava.
- **Decisão:** acrescentar as três à SSH-007 (`rules/sshd.yaml`) e à linha do ssh-audit em `dataset/baseline_mapping.csv`. O *encrypt-then-MAC* não resolve a fraqueza do MD5 nem a da etiqueta SHA-1 truncada a 96 bits.
- **Teste:** novo caso em `test_uma_regra` com `hmac-md5-etm@openssh.com`.

## 2026-12-19 — Default de `PermitRootLogin`

- **Facto:** no OpenSSH 9.2p1 (`sshd -T -f /tmp/vazio`), o default de `PermitRootLogin` é `without-password` (= `prohibit-password`).
- **Decisão:** a SSH-002 fica como está (`not_in ["no"]`). Uma configuração sem `PermitRootLogin` continua a permitir o login de root por chave pública, por isso deve gerar alerta. O finding mostra a origem `por_omissao`.
- **Consequência para os casos:** todos os casos que não queiram disparar a SSH-002 têm de declarar `PermitRootLogin no`. Este comportamento dá um bom caso difícil (diretiva ausente → alerta por omissão), parecido com `ssh_hard_maxauthtries_ausente`.
- **Teste:** `test_permitrootlogin_ausente_usa_default`.
- **Limitação (para o artigo):** o resultado depende da versão. Noutras versões ou distribuições o default pode ser diferente, e por isso os defaults vêm de `sshd -T` da versão fixada.

## 2026-12-19 — Listas da SSH-001 e da SSH-006 fechadas com `ssh -Q`

- **SSH-001 (`ssh -Q kex`):** os três algoritmos da regra (`diffie-hellman-group1-sha1`, `diffie-hellman-group-exchange-sha1` e `diffie-hellman-group14-sha1`) existem no OpenSSH 9.2p1 do laboratório. A lista fica como está, e os casos que os usem podem ser testados também com o ssh-audit.
- **SSH-006 (`ssh -Q cipher`):** o padrão `-cbc$` apanha `3des-cbc`, `aes128-cbc`, `aes192-cbc` e `aes256-cbc`. O `^3des` também apanha o `3des-cbc`. O `arcfour*` já não existe no OpenSSH 9.2 (foi removido do servidor), mas o padrão `^arcfour` continua na regra porque a análise estática deve assinalar configurações antigas. Um caso que use `arcfour` é recusado pelo `sshd -t` e fica «só análise estática» (não entra nas métricas do ssh-audit).

## 2026-12-19 — Gravidade do `diffie-hellman-group14-sha1` (SSH-001)

- **Facto (RFC 9142, Tabela 12):** `group1-sha1` e `group-exchange-sha1` são SHOULD NOT. O `group14-sha1` é MAY: pode ser implementado, mas no fim da lista, só por compatibilidade com implementações antigas, e a RFC prevê que venha a ser descontinuado. Antes era MUST.
- **Decisão:** o `group14-sha1` continua na SSH-001 e a regra mantém a gravidade `high`. Motivos: usa SHA-1, a própria RFC 9142 só o aceita por legado, e o ssh-audit também o assinala como falha, o que mantém a SSH-001 comparável.
- **Alternativa rejeitada:** separá-lo numa regra própria com gravidade `medium`. Isso obrigava a uma 15.ª regra e a mudar a `ground_truth.csv` e a `coverage.csv`, por pouco ganho.
- **Limitação:** uma configuração que só tenha o `group14-sha1` no fim da lista, por compatibilidade, recebe um alerta `high`, quando segundo a RFC é apenas desaconselhada.

## 2026-12-19 — Referências das regras SSH

- As referências «CIS OpenSSH» foram substituídas pelo **CIS Debian Linux 12 Benchmark v2.0.0 (28/05/2026)**, porque o laboratório usa `debian:12-slim`. Os números foram confirmados no PDF: 5.1.16 (MaxAuthTries), 5.1.19 (PermitEmptyPasswords), 5.1.20 (PermitRootLogin) e 5.1.8 (DisableForwarding, que cobre o X11; nível 1 em workstations, nível 2 em servidores). Também se acrescentaram as recomendações de algoritmos às regras de criptografia: 5.1.12 (KexAlgorithms) na SSH-001, 5.1.6 (Ciphers) na SSH-006 e 5.1.15 (MACs) na SSH-007. Só citamos o número e o título, sem copiar texto do CIS.
- **SSH-003:** o CIS (v2.0.0, capítulo 5.1) não tem uma recomendação para desligar o `PasswordAuthentication`. Por isso a referência passou a ser o NISTIR 7966 e as Mozilla OpenSSH Guidelines, e a gravidade fica `low` (é uma questão de política, não uma vulnerabilidade).
- **SSH-001:** RFC 9142, secções 3.2.1 e 3.4 e Tabela 12, e CIS 5.1.12.

## 2026-12-19 — Defaults do Nginx (`confaudit/defaults/nginx.yaml`)

- **Versão fixada:** nginx 1.26.3 (imagem `nginx:1.26.3-bookworm`), OpenSSL 3.0.11 (compilado) / 3.0.15 (em execução), como está no README.
- **Fonte dos defaults:** a documentação oficial do nginx (`ngx_http_ssl_module` e `ngx_http_core_module`). `ssl_protocols TLSv1.2 TLSv1.3` é o default desde a versão 1.23.4, `ssl_ciphers HIGH:!aNULL:!MD5` e `server_tokens on`.
- **Porque não o `nginx -T`:** ao contrário do `sshd -T`, o `nginx -T` só mostra a configuração que está escrita nos ficheiros, não os valores por omissão. Por isso, no Nginx a fonte certa é a documentação da versão fixada.
- **Limitação:** a expansão de `ssl_ciphers` (TLS-002) usa o OpenSSL local, que pode ser diferente do OpenSSL do contentor (3.0.x). Fica para confirmar na Semana 2 (passo 2.3 do guia).

## 2026-12-19 — CLI: código de saída e formato JSON (a confirmar com o Brito)

- **Proposta:** manter tudo como está.
  - **Código de saída 1** quando há pelo menos um finding, 0 quando não há. É a convenção dos linters e permite usar o ConfAudit num pipeline de CI: a build falha se a configuração tiver problemas.
  - **JSON** com `target`, `count` e a lista `findings`, em que cada finding tem todos os campos do `Finding` (regra, gravidade, linha, contexto, valor, origem, justificação, correção e referência). É este JSON que o `run_confaudit.py` grava em `results/raw/confaudit/`.
- **Limitação conhecida:** o código 1 não distingue gravidades (um só `low` também dá 1). Trabalho futuro: uma opção `--fail-on high`.
- **Estado:** proposta da Filipa, a confirmar na reunião de fim de semana.

## 2026-12-19 — Semana 2: casos SSH (13) e ground truth

- **Casos:** cada caso de um só erro é uma cópia do `ssh_00_seguro.conf` com **uma única linha** alterada. Assim, se uma regra falhar, sabe-se exatamente qual foi.
  - Um erro cada: `ssh_05_empty_passwords` (SSH-004), `ssh_06_maxauthtries` (SSH-005, `MaxAuthTries 10`), `ssh_07_mac_md5` (SSH-007) e `ssh_08_x11` (SSH-008).
  - Difíceis, que testam o parser e não as regras:
    - `ssh_hard_primeiro_vence`: `no` na linha 3 e `yes` no fim → nada dispara;
    - `ssh_hard_maxauthtries_ausente`: sem a diretiva → SSH-005 pelo default 6;
    - `ssh_hard_match_root`: `PermitRootLogin yes` só dentro de `Match User admin` → SSH-002 nesse contexto, linha 12.
  - Composto: `ssh_composto` com root + CBC (`aes256-cbc`) + X11 → SSH-002, SSH-006 e SSH-008. Aproxima-se de um servidor real mal configurado. Inclui o CBC de propósito, para o ssh-audit também ter um positivo comparável neste caso.
- **Ground truth:** 8 linhas por caso SSH (104 no total). Nos casos difíceis, a coluna `notes` explica o porquê do valor esperado.
- **Resultado:** o ConfAudit acerta nos 13 casos (13 VP, 91 VN, 0 FP, 0 FN). O ssh-audit só tem JSON dos 5 primeiros casos; os novos são corridos com o `run_baselines.sh` na Semana 3.
- **A validar na Semana 3:**
  - os 8 casos novos têm de passar no `sshd -t` dentro do contentor;
  - o valor efetivo dos casos difíceis tem de ser confirmado com `sshd -T` (e com `sshd -T -C user=admin,...` no do Match).

## 2026-12-19 — Relatório em texto mais legível (`report.py`)

- **Mudança:**
  - resumo por gravidade no topo (`3 problema(s) encontrado(s): 2 high, 1 low`);
  - os findings de cada grupo ficam ordenados por linha;
  - a linha e o contexto passam para uma linha própria «Onde», que diz também quando o valor não está declarado («não declarado; valor por omissão» ou «herdado do nível superior»). Antes aparecia só «(por_omissao)».
- **Porquê:** é o relatório que se mostra na demo, e o `ssh_composto` tem de se ler sem explicação (passo 2.10 do guia).
- **O que não mudou:** o formato JSON, que é o usado nas métricas.
- `report.py` é um ficheiro partilhado: é preciso avisar o Brito.

## 2026-12-29 — OpenSSL local contra o do contentor (TLS-002)

- **Facto:** o OpenSSL do PC do Brito é o 3.5.9 e o do contentor `nginx:1.26.3-bookworm` é o 3.0.15. Nenhum dos dois conhece a suite `DES-CBC3-SHA` (3DES): dá `no cipher match`, mesmo com `@SECLEVEL=0`. Os dois conhecem a `NULL-SHA256` com `@SECLEVEL=0`, e a lista de suites que devolvem é igual.
- **Problema:** com uma suite 3DES, o `openssl ciphers -v` devolve erro, a expansão do motor fica vazia e a TLS-002 não dispara.
- **Decisão:** o caso `tls_02_ciphers` usa `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA256:@SECLEVEL=0;`, que dá o mesmo resultado nos dois ambientes.
- **Limitação (para o artigo):** a TLS-002 depende da versão do OpenSSL. Uma suite fraca que o OpenSSL já não conheça não é detetada (lista vazia). Por isso as versões estão fixadas e documentadas.

## 2026-12-29 — TLS-005 é comparável com o sslyze

- **Teste:** o sslyze 6.1.0 (`--http_headers`) correu em `tls_00_seguro` (com HSTS) e em `tls_05_sem_hsts` (sem HSTS). No primeiro, `strict_transport_security_header` vem com `max_age: 31536000`; no segundo vem `None`. O JSON está em `results/raw/sslyze/`.
- **Decisão:** a TLS-005 passa a `COMPARABLE` para o sslyze em `dataset/coverage.csv`.
- **Limitação (para o artigo):** o sslyze só pede a raiz `/`. Vê o HSTS do `server`, mas não deteta o caso em que um `add_header` num `location` anula o HSTS herdado (`tls_hard_add_header`), nem explica a causa. O ConfAudit deteta-o e indica a linha.

## 2026-12-29 — Referências das regras TLS

- **TLS-006:** referência passou a "CIS NGINX Benchmark v3.0.0, rec. 2.5.1 (server_tokens off)". A recomendação 2.5.1 confirmou-se numa página da Tenable sobre o v3.0.0. O CIS lista também uma versão 3.1.0, a confirmar no PDF.
- **TLS-001:** acrescentada a RFC 7568 (SSLv3), porque a RFC 8996 só trata do TLS 1.0 e 1.1.
- **TLS-002 a TLS-005:** mantidas as referências (NIST SP 800-52 Rev. 2, NIST SP 800-131A Rev. 2, RFC 6797 e Mozilla Server Side TLS). Os números das secções do NIST ficam por confirmar nos documentos.
