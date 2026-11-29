-- =========================================================
-- Biblioteca de Jogos — rode UMA vez em Supabase > SQL Editor > New query
-- (mesmo padrão do script da apostila: tabela, índice, trigger, RLS)
-- =========================================================

-- 1. TABELA
create table if not exists public.games (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 1 and 120),
  platform    text not null check (char_length(platform) between 1 and 60),
  cover_url   text check (cover_url is null or char_length(cover_url) <= 500),
  completed   boolean not null default false,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- 2. ÍNDICE
create index if not exists idx_games_created on public.games (created_at desc);

-- 3. TRIGGER updated_at
create or replace function public.set_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end $$;

drop trigger if exists trg_games_updated on public.games;
create trigger trg_games_updated before update on public.games
  for each row execute function public.set_updated_at();

-- 4. PRIVILÉGIOS + RLS
-- Sem políticas = só a service role (usada pelo server.js) acessa a tabela.
-- Igual ao audit_logs da apostila. O navegador nunca fala com o banco.
revoke all on public.games from anon, authenticated;
alter table public.games enable row level security;
