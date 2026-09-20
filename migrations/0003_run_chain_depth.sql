alter table runs
    add column if not exists chain_depth integer not null default 0;
