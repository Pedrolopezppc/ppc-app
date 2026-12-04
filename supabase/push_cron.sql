-- ============================================================
-- PPC Training Lab · recordatorios programados de las notificaciones
-- Cada hora (minuto 2) llama a la función «push» con {"kind":"cron"}; la función decide qué toca
-- (bienestar a la hora que elija cada entrenador, aviso mensual el día 1 a las 9:00, hora de Madrid).
-- Se puede ejecutar varias veces. Requiere haber publicado la función «push».
-- ============================================================
create extension if not exists pg_cron;
create extension if not exists pg_net;
do $$ begin
  if exists (select 1 from cron.job where jobname = 'ppc-push-hourly') then perform cron.unschedule('ppc-push-hourly'); end if;
end $$;
select cron.schedule('ppc-push-hourly', '2 * * * *', $$
  select net.http_post(
    url := 'https://fvziddwtlwqqfqsviblq.supabase.co/functions/v1/push',
    body := '{"kind":"cron"}'::jsonb,
    headers := '{"Content-Type":"application/json"}'::jsonb,
    timeout_milliseconds := 30000);
$$);
select jobid, jobname, schedule from cron.job where jobname = 'ppc-push-hourly';
