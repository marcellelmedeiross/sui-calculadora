# Sui Calculadora

Calculadora de custo e preço de venda da Sui Cakes. **Uso interno, protegida por senha.**
Projeto separado do site público (`sui-cakes`).

## Como funciona
- `public/`: a página (HTML único), manifesto e ícones do app para iPhone.
- `api/`: funções do Vercel. `login` confere a senha e cria a sessão; `data` lê/grava no Supabase; `logout` encerra.
- Supabase (projeto `sui-cakes`): tabelas `calc_docs` e `calc_attempts`, com RLS ligado e **sem nenhuma política**. O público (chave anon) não lê nem grava nada; só o servidor, com a chave `service_role`.

## Segurança
- Senha conferida só no servidor, comparação em tempo constante. Ela **não está no código**: fica na variável `CALC_PIN`.
- Sessão em cookie `HttpOnly`, `Secure`, `SameSite=Strict` (30 dias), assinada com `SESSION_SECRET`.
- 5 erros por aparelho/rede bloqueiam por 30 minutos.
- Escritas só aceitas da própria página (cabeçalho `x-sui` + checagem de origem).
- CSP restrita, HSTS, `noindex`, sem cache nas rotas da API; página sem link em nenhum lugar.
- Nenhum dado de custo fica salvo no aparelho (sem localStorage).

## Variáveis de ambiente (Vercel > Settings > Environment Variables)
| Nome | O que é |
|---|---|
| `SUPABASE_URL` | `https://fbauwszfgaqjpoqqzizy.supabase.co` |
| `SUPABASE_SERVICE_ROLE_KEY` | chave **secret / service_role** do Supabase (nunca a anon) |
| `CALC_PIN` | a senha de entrada |
| `SESSION_SECRET` | texto aleatório longo (32+ caracteres) |

Nunca coloque esses valores no GitHub. Para trocar a senha: mude `CALC_PIN` no Vercel e faça Redeploy.

## iPhone
Abrir o endereço no Safari > Compartilhar > **Adicionar à Tela de Início**.
