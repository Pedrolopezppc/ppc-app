-- ============================================================
-- PPC Training Lab · mejoras (errores, copias automáticas, resumen semanal y sesión del día)
-- Pégalo entero en Supabase › SQL Editor › New query › Run. Se puede ejecutar varias veces.
-- Requiere setup.sql, deportistas.sql y push.sql.
-- ============================================================

-- 1) Registro de errores de la app (entrenadores y deportistas)
create table if not exists public.client_errors (
  id bigserial primary key,
  at timestamptz not null default now(),
  user_id uuid default auth.uid(),
  role text, coach_id uuid, athlete_id text,
  msg text not null, src text default '', ua text default '', ver text default '', n int default 1
);
create index if not exists client_errors_coach_idx on public.client_errors (coach_id, at desc);
alter table public.client_errors enable row level security;
revoke all on public.client_errors from anon, authenticated;
create or replace function public.log_client_error(p_msg text, p_src text default '', p_ua text default '', p_ver text default '') returns boolean
language plpgsql security definer set search_path = public as $$
declare r text; c uuid; a text; m text := left(coalesce(p_msg, ''), 600); last public.client_errors;
begin
  if auth.uid() is null or m = '' then return false; end if;
  if public.is_coach() then r := 'coach'; c := auth.uid();
  else select 'athlete', u.coach_id, u.athlete_id into r, c, a from public.athlete_users u where u.user_id = auth.uid(); end if;
  if (select count(*) from public.client_errors where user_id = auth.uid() and at > now() - interval '1 hour') > 60 then return false; end if;
  select * into last from public.client_errors where user_id = auth.uid() and msg = m and at > now() - interval '1 day' order by id desc limit 1;
  if found then update public.client_errors set n = n + 1, at = now() where id = last.id; return true; end if;
  insert into public.client_errors (user_id, role, coach_id, athlete_id, msg, src, ua, ver) values (auth.uid(), r, c, a, m, left(coalesce(p_src, ''), 400), left(coalesce(p_ua, ''), 200), left(coalesce(p_ver, ''), 40));
  delete from public.client_errors where at < now() - interval '60 days';
  return true;
end $$;
-- El entrenador ve los suyos y los de sus deportistas
create or replace function public.client_errors_mine(p_days int default 14) returns table (at timestamptz, role text, athlete_id text, msg text, src text, ua text, ver text, n int)
language sql stable security definer set search_path = public as $$
  select e.at, e.role, e.athlete_id, e.msg, e.src, e.ua, e.ver, e.n from public.client_errors e
  where e.coach_id = auth.uid() and public.is_coach() and e.at > now() - make_interval(days => greatest(1, least(p_days, 60))) order by e.at desc limit 200;
$$;
revoke all on function public.log_client_error(text, text, text, text) from public, anon;
grant execute on function public.log_client_error(text, text, text, text) to authenticated;
revoke all on function public.client_errors_mine(int) from public, anon;
grant execute on function public.client_errors_mine(int) to authenticated;

-- 2) Copias de seguridad automáticas: carpeta privada «backups/<id del entrenador>/…» (solo la ve su dueño)
insert into storage.buckets (id, name, public, file_size_limit) values ('backups', 'backups', false, 52428800)
  on conflict (id) do update set public = false;
drop policy if exists backups_own_read on storage.objects;
create policy backups_own_read on storage.objects for select to authenticated using (bucket_id = 'backups' and public.is_coach() and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists backups_own_insert on storage.objects;
create policy backups_own_insert on storage.objects for insert to authenticated with check (bucket_id = 'backups' and public.is_coach() and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists backups_own_delete on storage.objects;
create policy backups_own_delete on storage.objects for delete to authenticated using (bucket_id = 'backups' and public.is_coach() and (storage.foldername(name))[1] = auth.uid()::text);

-- 3) Para la función «push»: sesión de hoy por la mañana y resumen semanal del entrenador
-- Deportistas con avisos y sesión finalizada hoy sin registrar (una vez al día), a la hora del recordatorio de su entrenador
create or replace function public.push_srv_today(p_date text, p_hour int) returns jsonb
language plpgsql security definer set search_path = public as $$
declare out jsonb;
begin
  with c as (
    select co.user_id as coach_id from public.coaches co
    left join public.docs st on st.col = 'settings' and st.id = 'main:' || co.user_id::text
    where coalesce(nullif(st.data->>'pushWell', '')::int, 8) = p_hour and coalesce(st.data->>'pushToday', 'true') <> 'false'),
  a as (
    select distinct s.coach_id, s.athlete_id from public.push_subs s join c on c.coach_id = s.coach_id where s.role = 'athlete'),
  ses as (
    select a.coach_id, a.athlete_id, jsonb_agg(d.data->>'name' order by d.data->>'time', d.id) as names
    from a join public.docs d on d.col = 'sessions' and d.owner = a.coach_id and d.data->>'athleteId' = a.athlete_id
    where d.data->>'date' = p_date and d.data->>'status' = 'finalizada' and coalesce(d.data->>'isTemplate', 'false') <> 'true'
      and coalesce(d.data->'log'->>'done', 'false') <> 'true' and coalesce(d.data->>'locked', 'false') <> 'true'
    group by a.coach_id, a.athlete_id),
  n as (
    insert into public.push_log (k) select 'today:' || ses.coach_id || ':' || ses.athlete_id || ':' || p_date from ses on conflict (k) do nothing returning k)
  select coalesce(jsonb_agg(jsonb_build_object('coach_id', ses.coach_id, 'athlete_id', ses.athlete_id, 'names', ses.names,
    'well', not exists (select 1 from public.docs w where w.col = 'wellness' and w.owner = ses.coach_id and w.data->>'athleteId' = ses.athlete_id and w.data->>'date' = p_date),
    'name', (select coalesce(d.data->>'name', '') from public.docs d where d.col = 'athletes' and d.id = ses.athlete_id and d.owner = ses.coach_id))), '[]'::jsonb) into out
  from ses where exists (select 1 from n where n.k = 'today:' || ses.coach_id || ':' || ses.athlete_id || ':' || p_date);
  return out;
end $$;
-- Resumen de la semana pasada (lunes a domingo) para cada entrenador con avisos activados (una vez por semana)
create or replace function public.push_srv_week(p_from text, p_to text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare out jsonb;
begin
  with c as (select distinct s.user_id as coach_id from public.push_subs s left join public.docs st on st.col = 'settings' and st.id = 'main:' || s.user_id::text where s.role = 'coach' and coalesce(st.data->>'pushWeek', 'true') <> 'false'),
  n as (insert into public.push_log (k) select 'week:' || c.coach_id || ':' || p_from from c on conflict (k) do nothing returning k),
  cc as (select c.coach_id from c where exists (select 1 from n where n.k = 'week:' || c.coach_id || ':' || p_from)),
  st as (
    select cc.coach_id,
      (select count(*) from public.docs d where d.col = 'sessions' and d.owner = cc.coach_id and d.data->>'status' = 'finalizada' and coalesce(d.data->>'isTemplate', 'false') <> 'true' and d.data->>'date' between p_from and p_to) as planned,
      (select count(*) from public.docs d where d.col = 'sessions' and d.owner = cc.coach_id and coalesce(d.data->>'isTemplate', 'false') <> 'true' and d.data->>'date' between p_from and p_to and d.data->'log'->>'done' = 'true') as done,
      (select count(*) from public.docs d where d.col = 'athletes' and d.owner = cc.coach_id) as athletes,
      (select count(distinct d.data->>'athleteId') from public.docs d where d.col = 'wellness' and d.owner = cc.coach_id and d.data->>'date' between p_from and p_to) as well_ath,
      (select count(*) from public.docs d where d.col = 'wellness' and d.owner = cc.coach_id and d.data->>'date' between p_from and p_to and coalesce(nullif(d.data->>'pain', '')::int, 0) >= 2) as pain,
      (select count(*) from public.docs d where d.col = 'sessions' and d.owner = cc.coach_id and coalesce(d.data->>'isTemplate', 'false') <> 'true' and d.data->>'date' > p_to and d.data->>'date' <= to_char((p_to::date + 7), 'YYYY-MM-DD') and coalesce(d.data->>'status', 'borrador') <> 'finalizada') as drafts_next
    from cc)
  select coalesce(jsonb_agg(to_jsonb(st)), '[]'::jsonb) into out from st;
  return out;
end $$;
do $$ declare f text; begin
  foreach f in array array['push_srv_today(text,int)', 'push_srv_week(text,text)'] loop
    execute 'revoke all on function public.' || f || ' from public, anon, authenticated';
    begin execute 'grant execute on function public.' || f || ' to service_role'; exception when undefined_object then null; end;
  end loop;
end $$;

select 'ok' as mejoras;
