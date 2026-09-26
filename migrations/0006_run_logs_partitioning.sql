-- `run_logs` now needs bounded retention, and the architecture plan called
-- for dropping whole day partitions rather than row-by-row deletes. This
-- follows the same "don't try to mutate in place if real data makes that
-- unsafe" lesson as 0002: Postgres can't turn a populated plain table into
-- a range-partitioned one with a simple alter, so build the new shape,
-- copy real rows across, then swap it in.
alter table run_logs rename to run_logs_old;

create table run_logs (
    run_id      uuid not null references runs(id) on delete cascade,
    seq         bigint generated always as identity,
    ts          timestamptz not null default now(),
    level       text not null,
    message     text not null
) partition by range (ts);

do $$
declare
    first_day timestamptz;
    last_day  timestamptz;
    day_start timestamptz;
begin
    select coalesce(
        date_trunc('day', min(ts) at time zone 'UTC') at time zone 'UTC',
        date_trunc('day', now() at time zone 'UTC') at time zone 'UTC'
    )
    into first_day
    from run_logs_old;

    select greatest(
        coalesce(
            date_trunc('day', max(ts) at time zone 'UTC') at time zone 'UTC',
            date_trunc('day', now() at time zone 'UTC') at time zone 'UTC'
        ),
        date_trunc('day', (now() + interval '1 day') at time zone 'UTC') at time zone 'UTC'
    )
    into last_day
    from run_logs_old;

    day_start := first_day;
    while day_start <= last_day loop
        execute format(
            'create table %I partition of run_logs for values from (%L) to (%L)',
            'run_logs_p' || to_char(day_start at time zone 'UTC', 'YYYYMMDD'),
            day_start,
            day_start + interval '1 day'
        );
        day_start := day_start + interval '1 day';
    end loop;
end $$;

insert into run_logs (run_id, seq, ts, level, message)
overriding system value
select run_id, seq, ts, level, message
from run_logs_old
order by seq;

select setval(
    pg_get_serial_sequence('run_logs', 'seq'),
    coalesce((select max(seq) from run_logs), 1),
    coalesce((select count(*) > 0 from run_logs), false)
);

drop table run_logs_old;

create index run_logs_run_id_idx on run_logs (run_id, seq);
