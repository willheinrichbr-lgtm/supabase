# Backend financeiro — Integração e Setup

Schema SQL do backend financeiro (gestão de transações por projeto, plano de
contas e membros) rodando sobre Supabase, com segurança via Row Level Security
(RLS).

## Estrutura do banco

| Objeto | Descrição |
|---|---|
| `public.projects` | Projetos (ex.: empresas/centros de custo). Dono = `created_by`. |
| `public.project_members` | Membros por projeto, com papel `supervisor` ou `member`. |
| `public.accounts` | Plano de contas por projeto (`revenue`, `expense`, `asset`, `liability`, `equity`), hierárquico via `parent_id`, código único por projeto. |
| `public.transactions` | Lançamentos (`income`/`expense`) com `project_id` e `account_id` opcionais. `project_id` nulo = transação pessoal. |
| `public.v_cashflow_daily` | Fluxo de caixa diário por projeto (income/expense/net). |
| `public.v_cashflow_company_daily` | Fluxo de caixa diário consolidado (todos os projetos). |

Funções auxiliares (todas `security definer`, sem recursão de RLS):

- `auth.is_admin()` — admin é quem tem `user_metadata.role = 'admin'` no JWT.
- `public.can_access_project(project_id, user_id)` — leitura: dono ou membro.
- `public.can_manage_project(project_id, user_id)` — gestão: dono, supervisor ou admin.
- `public.account_belongs_to_project(account_id, project_id)` — valida vínculo conta→projeto no insert de transação.
- `public.list_users(q)` — busca usuários por e-mail (retorna `id`, `email`) para a UI de gestão de membros. Disponível apenas para `authenticated`.

## Como aplicar

### Opção A — Projeto novo (recomendado)

Cole o conteúdo de [`000_setup_completo.sql`](./000_setup_completo.sql) no
**SQL Editor** do Supabase Studio e execute. O script é idempotente: pode ser
executado mais de uma vez e também converge uma base que já tenha parte das
migrações aplicadas.

Via `psql`:

```bash
psql "$DATABASE_URL" -f sql/000_setup_completo.sql
```

### Opção B — Histórico de migrações

Aplicar os arquivos em ordem: `001` → `007`. Representam a evolução real do
schema (políticas criadas e depois substituídas). Atenção: `002_projects.sql`
usa `create policy if not exists`, sintaxe que o PostgreSQL não aceita — essas
políticas são recriadas em `003`/`004`, então prefira a Opção A.

## Tornando um usuário admin

O papel de admin vem do `user_metadata` do JWT. No Supabase Studio:
**Authentication → Users → (usuário) → User Metadata**, adicione:

```json
{ "role": "admin" }
```

O usuário precisa renovar a sessão (novo login ou refresh do token) para o
JWT refletir a mudança.

## Integração com o frontend

O frontend conecta com as credenciais do projeto Supabase:

```env
VITE_SUPABASE_URL=https://<project-ref>.supabase.co
VITE_SUPABASE_ANON_KEY=<anon key>
```

Exemplos com `@supabase/supabase-js`:

```ts
// Lançamentos visíveis ao usuário logado (RLS filtra automaticamente)
const { data } = await supabase
  .from('transactions')
  .select('*, accounts(code, name)')
  .order('date', { ascending: false })

// Fluxo de caixa diário de um projeto
const { data } = await supabase
  .from('v_cashflow_daily')
  .select('*')
  .eq('project_id', projectId)

// Busca de usuários para adicionar membros
const { data } = await supabase.rpc('list_users', { q: 'maria' })
```

Regras impostas pelo RLS (resumo):

- **Ler transações**: dono da transação, dono/membro do projeto, ou admin.
- **Inserir transações**: sempre como o próprio usuário (`user_id = auth.uid()`); se houver `account_id`, a conta precisa pertencer ao mesmo projeto.
- **Plano de contas**: leitura para quem acessa o projeto; criação/edição/remoção só para dono, supervisor ou admin.
- **Membros**: cada um enxerga os próprios vínculos (admin enxerga todos); só o dono do projeto (ou admin) adiciona/remove membros.

## Self-hosted (Docker)

O `docker/docker-compose.yml` deste repositório expõe o Studio na porta
definida por `STUDIO_PORT` no `.env` (ex.: `STUDIO_PORT=3000`). Suba com:

```bash
cd docker
cp .env.example .env   # ajuste as variáveis, inclusive STUDIO_PORT
docker compose up -d
```

## Limitações conhecidas (próximos passos)

- `transactions` não tem políticas de **update/delete** — pela API, lançamentos
  hoje são imutáveis para todos os perfis (só o `service_role` altera/remove).
- `project_members` não tem política de **update** — trocar o papel de um
  membro exige remover e adicionar de novo.
- Não há view de saldo por conta do plano de contas (apenas fluxo de caixa por
  projeto e consolidado).
