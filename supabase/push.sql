-- ============================================================
-- PPC Training Lab · notificaciones de la app (Web Push)
-- Pégalo entero en Supabase › SQL Editor › New query › Run. Se puede ejecutar varias veces.
-- Requiere setup.sql y deportistas.sql. Después: push_cron.sql (recordatorios programados).
-- ============================================================

-- 1) Dispositivos con avisos activados (uno por móvil/ordenador y navegador)
create table if not exists public.push_subs (
  endpoint   text primary key,
  user_id    uuid not null references auth.users(id) on delete cascade,
  role       text not null check (role in ('coach', 'athlete')),
  coach_id   uuid,
  athlete_id text,
  p256dh     text not null,
  auth       text not null,
  ua         text default '',
  created_at timestamptz default now(),
  last_ok    timestamptz
);
create index if not exists push_subs_user_idx on public.push_subs (user_id);
create index if not exists push_subs_ath_idx on public.push_subs (coach_id, athlete_id);
alter table public.push_subs enable row level security;
revoke all on public.push_subs from anon, authenticated;

-- Claves VAPID (las crea la función «push» la primera vez) y registro para no repetir avisos programados
create table if not exists public.push_private (k text primary key, v text not null);
alter table public.push_private enable row level security;
revoke all on public.push_private from anon, authenticated;
create table if not exists public.push_log (k text primary key, at timestamptz default now());
alter table public.push_log enable row level security;
revoke all on public.push_log from anon, authenticated;

alter table public.athlete_inbox add column if not exists notified_at timestamptz;

-- 2) Desde la app: activar / desactivar los avisos de este dispositivo
create or replace function public.push_subscribe(p_endpoint text, p_p256dh text, p_auth text, p_ua text default '') returns text
language plpgsql security definer set search_path = public as $$
declare r text; c uuid; a text;
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  if (p_endpoint !~ '^https://([a-z0-9-]+\.)*(googleapis\.com|push\.apple\.com|push\.services\.mozilla\.com|notify\.windows\.com)/' and coalesce(current_setting('ppc.push_test', true), '') <> 'on') or length(p_endpoint) > 1000 or length(coalesce(p_p256dh, '')) < 40 or length(coalesce(p_auth, '')) < 10 then raise exception 'bad subscription'; end if;
  if public.is_coach() then r := 'coach'; c := auth.uid(); a := null;
  else
    select 'athlete', u.coach_id, u.athlete_id into r, c, a from public.athlete_users u where u.user_id = auth.uid();
    if r is null then raise exception 'no role'; end if;
  end if;
  insert into public.push_subs (endpoint, user_id, role, coach_id, athlete_id, p256dh, auth, ua)
  values (p_endpoint, auth.uid(), r, c, a, p_p256dh, p_auth, left(coalesce(p_ua, ''), 200))
  on conflict (endpoint) do update set user_id = excluded.user_id, role = excluded.role, coach_id = excluded.coach_id, athlete_id = excluded.athlete_id,
    p256dh = excluded.p256dh, auth = excluded.auth, ua = excluded.ua, created_at = now();
  return r;
end $$;
create or replace function public.push_unsubscribe(p_endpoint text) returns boolean
language sql security definer set search_path = public as $$
  with d as (delete from public.push_subs where endpoint = p_endpoint and user_id = auth.uid() returning 1) select count(*) > 0 from d;
$$;
-- El entrenador ve qué deportistas suyos tienen los avisos activados (cuántos dispositivos)
create or replace function public.push_athletes() returns table (athlete_id text, devices int)
language sql stable security definer set search_path = public as $$
  select s.athlete_id, count(*)::int from public.push_subs s where s.role = 'athlete' and s.coach_id = auth.uid() group by s.athlete_id;
$$;
revoke all on function public.push_subscribe(text, text, text, text) from public, anon;
revoke all on function public.push_unsubscribe(text) from public, anon;
revoke all on function public.push_athletes() from public, anon;
grant execute on function public.push_subscribe(text, text, text, text) to authenticated;
grant execute on function public.push_unsubscribe(text) to authenticated;
grant execute on function public.push_athletes() to authenticated;

-- 3) Solo para la función «push» del servidor (service_role)
create or replace function public.push_srv_keys(p_pub text default null, p_priv text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if p_pub is not null and p_priv is not null then
    insert into public.push_private (k, v) values ('vapid', jsonb_build_object('pub', p_pub, 'priv', p_priv)::text) on conflict (k) do nothing;
  end if;
  return (select v::jsonb from public.push_private where k = 'vapid');
end $$;
create or replace function public.push_srv_who(p_uid uuid) returns jsonb
language sql stable security definer set search_path = public as $$
  select case when exists (select 1 from public.coaches where user_id = p_uid) then jsonb_build_object('role', 'coach', 'coach_id', p_uid)
    else (select jsonb_build_object('role', 'athlete', 'coach_id', u.coach_id, 'athlete_id', u.athlete_id) from public.athlete_users u where u.user_id = p_uid) end;
$$;
-- Dispositivos de destino: de un usuario, de los entrenadores indicados o de unos deportistas de un entrenador
create or replace function public.push_srv_subs(p_user uuid default null, p_coach uuid default null, p_athletes text[] default null, p_role text default null) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('endpoint', s.endpoint, 'p256dh', s.p256dh, 'auth', s.auth, 'athlete_id', s.athlete_id, 'user_id', s.user_id)), '[]'::jsonb)
  from public.push_subs s
  where (p_user is null or s.user_id = p_user)
    and (p_coach is null or s.coach_id = p_coach)
    and (p_role is null or s.role = p_role)
    and (p_athletes is null or s.athlete_id = any(p_athletes));
$$;
create or replace function public.push_srv_drop(p_endpoints text[]) returns int
language sql security definer set search_path = public as $$
  with d as (delete from public.push_subs where endpoint = any(p_endpoints) returning 1) select count(*)::int from d;
$$;
create or replace function public.push_srv_ok(p_endpoints text[]) returns int
language sql security definer set search_path = public as $$
  with d as (update public.push_subs set last_ok = now() where endpoint = any(p_endpoints) returning 1) select count(*)::int from d;
$$;
-- Respuestas nuevas de un deportista sin avisar todavía (se marcan como avisadas al leerlas)
create or replace function public.push_srv_inbox(p_user uuid) returns jsonb
language sql security definer set search_path = public as $$
  with t as (
    update public.athlete_inbox i set notified_at = now()
     where i.user_id = p_user and i.notified_at is null and i.created_at > now() - interval '1 day'
    returning i.id, i.athlete_id, i.coach_id, i.code, i.kind, i.ref)
  select coalesce(jsonb_agg(jsonb_build_object('id', t.id, 'athlete_id', t.athlete_id, 'coach_id', t.coach_id, 'code', t.code, 'kind', t.kind, 'ref', t.ref,
    'name', (select trim(coalesce(d.data->>'name', '') || ' ' || coalesce(d.data->>'surname', '')) from public.docs d where d.col = 'athletes' and d.id = t.athlete_id and d.owner = t.coach_id),
    'sname', (select d.data->>'name' from public.docs d where d.col in ('sessions', 'fieldsessions') and d.id = t.ref and d.owner = t.coach_id limit 1)) order by t.id), '[]'::jsonb) from t;
$$;
-- Deportistas que son de ese entrenador (con su nombre)
create or replace function public.push_srv_own(p_coach uuid, p_athletes text[]) returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'name', coalesce(d.data->>'name', ''))), '[]'::jsonb)
  from public.docs d where d.col = 'athletes' and d.owner = p_coach and d.id = any(p_athletes);
$$;
-- Recordatorio diario del bienestar: deportistas con avisos cuyo entrenador lo tiene a esta hora y que hoy aún no lo han rellenado
create or replace function public.push_srv_well(p_date text, p_hour int) returns jsonb
language plpgsql security definer set search_path = public as $$
declare out jsonb;
begin
  with c as (
    select co.user_id as coach_id from public.coaches co
    left join public.docs st on st.col = 'settings' and st.id = 'main:' || co.user_id::text
    where coalesce(nullif(st.data->>'pushWell', '')::int, 8) = p_hour),
  a as (
    select distinct s.coach_id, s.athlete_id from public.push_subs s join c on c.coach_id = s.coach_id
    where s.role = 'athlete'
      and not exists (select 1 from public.docs w where w.col = 'wellness' and w.owner = s.coach_id and w.data->>'athleteId' = s.athlete_id and w.data->>'date' = p_date)),
  n as (
    insert into public.push_log (k) select 'well:' || a.coach_id || ':' || a.athlete_id || ':' || p_date from a on conflict (k) do nothing returning k)
  select coalesce(jsonb_agg(jsonb_build_object('coach_id', a.coach_id, 'athlete_id', a.athlete_id,
    'name', (select coalesce(d.data->>'name', '') from public.docs d where d.col = 'athletes' and d.id = a.athlete_id and d.owner = a.coach_id))), '[]'::jsonb) into out
  from a where exists (select 1 from n where n.k = 'well:' || a.coach_id || ':' || a.athlete_id || ':' || p_date);
  delete from public.push_log where at < now() - interval '45 days';
  return out;
end $$;
-- Aviso mensual de informes (una vez por entrenador y mes)
create or replace function public.push_srv_month(p_ym text) returns jsonb
language sql security definer set search_path = public as $$
  with c as (select distinct s.user_id from public.push_subs s where s.role = 'coach'),
  n as (insert into public.push_log (k) select 'mes:' || c.user_id || ':' || p_ym from c on conflict (k) do nothing returning k)
  select coalesce(jsonb_agg(split_part(n.k, ':', 2)), '[]'::jsonb) from n;
$$;
do $$ declare f text; begin
  foreach f in array array['push_srv_keys(text,text)', 'push_srv_who(uuid)', 'push_srv_subs(uuid,uuid,text[],text)', 'push_srv_drop(text[])', 'push_srv_ok(text[])', 'push_srv_inbox(uuid)', 'push_srv_own(uuid,text[])', 'push_srv_well(text,int)', 'push_srv_month(text)'] loop
    execute 'revoke all on function public.' || f || ' from public, anon, authenticated';
    begin execute 'grant execute on function public.' || f || ' to service_role'; exception when undefined_object then null; end;
  end loop;
end $$;

select 'ok' as push, (select count(*) from public.push_subs) as dispositivos;
