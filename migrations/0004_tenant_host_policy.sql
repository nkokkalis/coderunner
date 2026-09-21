alter table tenants
    add column host_policy jsonb not null default '{}'::jsonb;
