drop index if exists admin_user_index_tenant_added_idx;
drop index if exists account_index_account_updated_idx;
alter table admin_user_index drop column if exists added_at;
alter table account_index drop column if exists account_updated_at;
