-- ============================================================
-- PPC Training Lab · diciembre 2026: recordatorio de sesiones sin registrar (21:00, hora de Madrid)
-- Devuelve, una vez por deportista y día, las sesiones de hoy y de ayer publicadas que aún no tienen registro
-- (ni del entrenador ni enviado por el deportista). Ajuste del entrenador: settings.pushLog (por defecto, activado).
-- Se puede ejecutar varias veces.
-- ============================================================
create or replace function public.push_srv_unlogged(p_date text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare out jsonb;
begin
  with c as (
    select co.user_id as coach_id from public.coaches co
    left join public.docs st on st.col = 'settings' and st.id = 'main:' || co.user_id::text
    where coalesce(st.data->>'pushLog', 'true') <> 'false'),
  a as (
    select distinct s.coach_id, s.athlete_id from public.push_subs s join c on c.coach_id = s.coach_id where s.role = 'athlete'),
  ses as (
    select a.coach_id, a.athlete_id, jsonb_agg(d.data->>'name' order by d.data->>'date', d.id) as names
    from a join public.docs d on d.col = 'sessions' and d.owner = a.coach_id and d.data->>'athleteId' = a.athlete_id
    where d.data->>'date' in (p_date, to_char(p_date::date - 1, 'YYYY-MM-DD'))
      and d.data->>'status' = 'finalizada' and coalesce(d.data->>'isTemplate', 'false') <> 'true'
      and (d.data->'log'->>'done') is null and coalesce(d.data->>'locked', 'false') <> 'true'
      and not exists (select 1 from public.athlete_inbox i where i.athlete_id = a.athlete_id and i.coach_id = a.coach_id and i.ref = d.id and i.kind = 's')
    group by a.coach_id, a.athlete_id),
  n as (
    insert into public.push_log (k) select 'unlog:' || ses.coach_id || ':' || ses.athlete_id || ':' || p_date from ses on conflict (k) do nothing returning k)
  select coalesce(jsonb_agg(jsonb_build_object('coach_id', ses.coach_id, 'athlete_id', ses.athlete_id, 'names', ses.names,
    'name', (select coalesce(d.data->>'name', '') from public.docs d where d.col = 'athletes' and d.id = ses.athlete_id and d.owner = ses.coach_id))), '[]'::jsonb) into out
  from ses where exists (select 1 from n where n.k = 'unlog:' || ses.coach_id || ':' || ses.athlete_id || ':' || p_date);
  return out;
end $$;
revoke all on function public.push_srv_unlogged(text) from public, anon, authenticated;
do $$ begin execute 'grant execute on function public.push_srv_unlogged(text) to service_role'; exception when undefined_object then null; end $$;
select 'ok' as mejoras_dic;
