alter table tenants
    add column max_concurrent_runs integer,
    add column max_runs_per_minute integer,
    add column max_cpu_seconds_per_day bigint,
    add constraint tenants_max_concurrent_runs_positive
        check (max_concurrent_runs is null or max_concurrent_runs > 0),
    add constraint tenants_max_runs_per_minute_positive
        check (max_runs_per_minute is null or max_runs_per_minute > 0),
    add constraint tenants_max_cpu_seconds_per_day_positive
        check (max_cpu_seconds_per_day is null or max_cpu_seconds_per_day > 0);

create index runs_tenant_finished_idx
    on runs(tenant_id, finished_at desc)
    where duration_ms is not null;
