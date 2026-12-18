# Primeiro resultado (fim da Semana 1)

Comparação entre o ConfAudit (análise estática da configuração) e o ssh-audit (análise do serviço em execução) nos 5 casos SSH que vêm no projeto.

## Ambiente

| Componente | Versão |
|---|---|
| Servidor SSH | OpenSSH 9.2p1 Debian-2+deb12u10 (`debian:12-slim`), OpenSSL 3.0.22 |
| ssh-audit | 3.3.0 |
| ConfAudit | regras `rules/sshd.yaml`, defaults reais gerados com `sshd -T` |

## Tabela

| Caso | Problema | ConfAudit | ssh-audit |
|---|---|---|---|
| ssh_00_seguro | nenhum | sem alertas | sem alertas |
| ssh_01_root_login | `PermitRootLogin yes` | SSH-002, linha 3 | não observável |
| ssh_02_password | `PasswordAuthentication yes` | SSH-003, linha 4 | não observável |
| ssh_03_cbc | `aes128-cbc` | SSH-006, linha 9 | `enc: aes128-cbc` (warn) |
| ssh_04_group1_sha1 | `diffie-hellman-group1-sha1` | SSH-001, linha 8 | `kex: diffie-hellman-group1-sha1` (fail) |

## Leitura dos resultados

- **ssh_01 e ssh_02:** o ssh-audit não vê `PermitRootLogin` nem `PasswordAuthentication`, porque só analisa o que o serviço expõe na negociação (algoritmos de KEX, cifras, MACs e chaves). O resultado "sem alertas" do ssh-audit nestes casos não significa que a configuração seja segura. Só o ConfAudit os deteta.
- **ssh_03 e ssh_04:** as duas ferramentas concordam no algoritmo fraco. O ConfAudit acrescenta a diretiva, a linha do ficheiro, o contexto, a justificação, a correção e a referência. O ssh-audit só indica o algoritmo e o nível (`warn` ou `fail`).
- **ssh_00_seguro:** nenhuma das duas ferramentas dispara nas listas de KEX, cifras e MACs.

## Notas

- O ssh-audit também reporta, no caso seguro, um `fail` na chave de host `ecdsa-sha2-nistp256` (lista `key`) e um aviso de DHEat (teste de taxa de ligações). Estas partes não são lidas por `ssh_audit_detected` (só olha para `kex`, `enc` e `mac`) e não afetam a tabela.
- Os JSON brutos estão em `results/raw/ssh-audit/`.

## Como foi obtido

1. ConfAudit: `python -m confaudit scan dataset/cases/sshd/ssh_<caso>.conf`
2. ssh-audit: para cada caso, a configuração foi copiada para o contentor `sshd`, validada com `sshd -t`, o serviço foi reiniciado e correu-se `ssh-audit -j sshd-test` a partir do contentor `tools`.
3. Os alertas foram lidos dos JSON, nas listas `kex`, `enc` e `mac`, com `notes.fail` ou `notes.warn`.