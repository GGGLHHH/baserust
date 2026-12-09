create index auth_event_id_idx on auth_event (id desc);

drop index admin_user_index_tenant_created_idx;
create index admin_user_index_tenant_created_idx on admin_user_index (tenant_id, created_at);

drop index account_index_created_idx;
create index account_index_created_at_idx on account_index (created_at);
