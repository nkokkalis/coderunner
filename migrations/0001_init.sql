-- Core schema. See the architecture plan for the full data model
-- rationale (idempotency keys, SKIP LOCKED leasing, partial indexes).

create extension if not exists pgcrypto;

create table tenants (
    id          uuid primary key default gen_random_uuid(),
    name        text not null unique,
    created_at  timestamptz not null default now()
);

create table api_keys (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null references tenants(id) on delete cascade,
    name        text not null,
    key_sha256  bytea not null unique,
    scopes      text[] not null default '{}',
    created_at  timestamptz not null default now(),
    revoked_at  timestamptz
);
create index api_keys_tenant_idx on api_keys(tenant_id) where revoked_at is null;

create type trigger_kind as enum ('cron', 'interval', 'event', 'manual');
create type misfire_policy as enum ('skip', 'backfill_one', 'backfill_all');
create type overlap_policy as enum ('allow', 'skip', 'queue');
create type run_status as enum (
    'pending', 'leased', 'running',
    'succeeded', 'failed', 'timed_out', 'cancelled', 'dead'
);

create table scripts (
    id                  uuid primary key default gen_random_uuid(),
    tenant_id           uuid not null references tenants(id) on delete cascade,
    name                text not null,
    active_version_id   uuid,
    max_concurrency     integer not null default 1,
    timeout_ms          bigint not null default 5000,
    memory_bytes        bigint not null default 67108864, -- 64 MiB
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),
    unique (tenant_id, name)
);

create table script_versions (
    id              uuid primary key default gen_random_uuid(),
    script_id       uuid not null references scripts(id) on delete cascade,
    version         integer not null,
    source          text not null,
    source_sha256   bytea not null,
    bytecode        bytea not null,
    luau_abi        integer not null,
    created_at      timestamptz not null default now(),
    unique (script_id, version)
);

alter table scripts
    add constraint scripts_active_version_fk
    foreign key (active_version_id) references script_versions(id);

create table triggers (
    id                  uuid primary key default gen_random_uuid(),
    script_id           uuid not null references scripts(id) on delete cascade,
    kind                trigger_kind not null,
    enabled             boolean not null default true,

    -- cron
    cron                text,
    timezone            text,
    -- interval
    interval_ms         bigint,
    -- event
    event_source        text,
    event_filter        jsonb,

    misfire_policy      misfire_policy not null default 'skip',
    overlap_policy      overlap_policy not null default 'skip',
    max_attempts        integer not null default 3,
    backoff_ms          bigint not null default 5000,

    next_run_at         timestamptz,
    last_run_at         timestamptz,

    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),

    constraint triggers_cron_fields check (
        kind <> 'cron' or (cron is not null and timezone is not null)
    ),
    constraint triggers_interval_fields check (
        kind <> 'interval' or interval_ms is not null
    ),
    constraint triggers_event_fields check (
        kind <> 'event' or event_source is not null
    )
);
create index triggers_due_idx on triggers(next_run_at) where enabled;
create index triggers_script_idx on triggers(script_id);

create table runs (
    id                  uuid primary key default gen_random_uuid(),
    tenant_id           uuid not null references tenants(id) on delete cascade,
    script_id           uuid not null references scripts(id) on delete cascade,
    script_version_id   uuid not null references script_versions(id),
    trigger_id          uuid references triggers(id) on delete set null,

    status              run_status not null default 'pending',
    scheduled_for       timestamptz,
    run_at              timestamptz not null default now(),
    attempt             integer not null default 1,
    payload             jsonb not null default '{}',

    lease_owner         text,
    lease_expires_at    timestamptz,

    started_at          timestamptz,
    finished_at         timestamptz,
    duration_ms         bigint,
    mem_peak_bytes      bigint,

    result              jsonb,
    error               text,
    error_kind          text,

    idempotency_key     text not null unique
);
create index runs_pending_idx on runs(run_at) where status = 'pending';
create index runs_leased_idx on runs(lease_expires_at) where status = 'leased';
create index runs_script_idx on runs(script_id, run_at desc);
create index runs_tenant_idx on runs(tenant_id, run_at desc);

create table run_logs (
    run_id      uuid not null references runs(id) on delete cascade,
    seq         integer not null,
    ts          timestamptz not null default now(),
    level       text not null,
    message     text not null,
    primary key (run_id, seq)
);

create table kv (
    script_id   uuid not null references scripts(id) on delete cascade,
    key         text not null,
    value       jsonb not null,
    updated_at  timestamptz not null default now(),
    expires_at  timestamptz,
    primary key (script_id, key)
);
create index kv_expires_idx on kv(expires_at) where expires_at is not null;

create table webhooks (
    id              uuid primary key default gen_random_uuid(),
    script_id       uuid not null references scripts(id) on delete cascade,
    token_sha256    bytea not null unique,
    hmac_secret     bytea,
    enabled         boolean not null default true,
    created_at      timestamptz not null default now()
);
