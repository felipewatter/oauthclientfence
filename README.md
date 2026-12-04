# OAuthClientFence

**OAuth & OpenID Connect Client Security Governance Engine**

[![CI](https://github.com/felipewatter/oauthclientfence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/oauthclientfence/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/oauthclientfence)](https://github.com/felipewatter/oauthclientfence/releases) [![Python](https://img.shields.io/badge/Python-3.11--3.14-blue)](https://www.python.org/) [![MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

Português | [English](README.en.md)

Motor offline de análise de configurações de clientes OAuth 2.0 e OpenID Connect. Permite que equipes IAM, AppSec e DevSecOps inspecionem contratos de segurança antes de promover mudanças, sem acessar o provedor de identidade ou fornecer credenciais.

![Arquitetura OAuthClientFence](docs/assets/architecture.svg)

## Problema e proposta

Um cliente pode operar com callbacks excessivamente permissivos, fluxos legados, escopos não aprovados ou proteção insuficiente contra replay. OAuthClientFence analisa declarações normalizadas, não sessões reais; o modo `diff` também sinaliza alterações sensíveis em relação a uma baseline aprovada. Não substitui controles do IdP, teste de integração ou auditoria de conformidade.

## Funcionalidades

- 20 regras de auditoria + 5 tipos de drift: S256, fluxos legados, redirects exatos, URI, allowlists, autenticação pública/confidencial, refresh tokens, origens e múltiplos emissores.
- Perfil conservador: host DNS exato, HTTPS e exceção opcional de loopback nativo literal; rejeição de wildcard, credenciais em URI, fragmentos e codificações ambíguas.
- Contrato JSON estrito v1: campos obrigatórios, tipos, duplicatas, limites e erros sem ecoar os valores fornecidos.
- Relatórios texto, JSON e SARIF 2.1.0; severidade, ID de regra, fingerprint estável e SHA-256 dos bytes de entrada.
- Gate determinístico com limiar configurável. Sem dependência de runtime, rede, banco ou privilégio administrativo.
- Pacote Python zipapp portátil, código-fonte e checksums; CI para Linux, Windows e macOS.

## Início rápido

Requer Python 3.11 ou superior dentro da faixa testada (3.11–3.14). A partir da raiz do repositório:

```sh
git clone https://github.com/felipewatter/oauthclientfence.git
cd oauthclientfence
python -m oauthclientfence audit --inventory examples/baseline.json --policy examples/policy.json
python -m oauthclientfence audit --inventory examples/candidate.json --policy examples/policy.json --format json
python -m oauthclientfence diff --baseline examples/baseline.json --inventory examples/candidate.json --policy examples/policy.json --format sarif
```

A baseline de exemplo deve passar; o candidato inseguro deve retornar 1. No Windows, use `py -3` se `python` não estiver no PATH. Para usar o artefato portátil, após baixar da release e verificar SHA-256:

```sh
python oauthclientfence-1.0.0.pyz --version
python oauthclientfence-1.0.0.pyz audit --inventory examples/baseline.json --policy examples/policy.json
```

## Exemplo de contrato e fluxo operacional

O arquivo `examples/policy.json` delimita os hosts e escopos aceitos. `examples/baseline.json` representa três clientes aprovados (SPA, desktop e serviço). `examples/candidate.json` introduz regressões sintéticas. Nenhum arquivo contém credenciais reais. Veja [contrato integral](docs/INPUT.md).

![Fluxo de governança](docs/assets/gate.svg)

| Exit code | Significado |
|---|---|
| 0 | Nenhum finding atinge o limiar |
| 1 | Gate bloqueado |
| 2 | Entrada inválida ou argumento incorreto |

Por padrão, findings high/critical bloqueiam; `--fail-on medium` também bloqueia medium. A aprovação humana e a atualização protegida da baseline são externas. Um gate PASS pode conter findings abaixo do limiar. Compare o candidato com baseline e política confiáveis, não com versões alteradas pelo próprio solicitante.

## Integração DevSecOps

```sh
python -m oauthclientfence diff --baseline approved.json --inventory proposed.json --policy protected-policy.json --fail-on medium --format json > report.json
```

Preserve o código de saída do processo. Faça upload do relatório em etapa `if: always()` se apropriado, com acesso restrito. SARIF contém resultados de política sem localização em arquivo; a aceitação por plataformas de code scanning não foi validada. Não publique inventários reais nem relatórios com IDs sensíveis. SHA-256 não é assinatura digital.

## Testes e build

```sh
python -m compileall -q oauthclientfence scripts tests
python -m unittest discover -s tests -v
python scripts/build.py
python scripts/smoke.py
```

O workflow CI executa os testes e smoke em matriz de 12 combinações. O workflow de release é acionado por tag e exige nova matriz bem-sucedida antes de publicar. O pacote não tem dependências externas de runtime.

## Estrutura

```text
oauthclientfence/       motor, modelo e CLI
examples/               fixtures sintéticas
tests/                  testes de regras, parser, CLI
scripts/                build e smoke test
docs/                   arquitetura, regras, contrato, threat model
.github/workflows/      CI e release
```

## Documentação

- [Arquitetura](docs/ARCHITECTURE.md) · [Contrato JSON](docs/INPUT.md) · [Catálogo de regras](docs/RULES.md)
- [Threat model](docs/THREAT_MODEL.md) · [Release](docs/RELEASING.md) · [Segurança](SECURITY.md) · [Contribuição](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md) · [Release notes](RELEASE_NOTES.md)

## Limitações e referências

Não conecta ao Keycloak, Entra ID, Auth0 ou outros IdPs. A normalização de exportações é manual. Não valida runtime, assinaturas JWT, consentimento, DNS, propriedade do domínio nem aplicação efetiva de PKCE/refresh/mix-up; o perfil rejeita esquemas privados nativos e HTTPS com IP literal. Hosts aprovados não restringem portas/caminhos; a baseline protege mudanças de strings exatas. Não é certificação RFC. Referências: [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html), [RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [Keycloak Client Policies](https://github.com/keycloak/keycloak/blob/main/docs/documentation/server_admin/topics/clients/client-policies.adoc).

## Autor e licença

Felipe Silva — [@felipewatter](https://github.com/felipewatter). Licença [MIT](LICENSE). Contribuições são bem-vindas; divulgue vulnerabilidades de forma responsável.
