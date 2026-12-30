create index admin_user_index_roles_idx on admin_user_index using gin (roles);

drop index admin_user_index_tenant_added_asc_idx;
drop index admin_user_index_tenant_added_desc_idx;
drop index admin_user_index_tenant_created_asc_idx;
drop index admin_user_index_tenant_created_desc_idx;
create index admin_user_index_tenant_added_idx
    on admin_user_index (tenant_id, added_at desc nulls last, user_id desc);
create index admin_user_index_tenant_created_idx
    on admin_user_index (tenant_id, created_at desc nulls last, user_id desc);

drop index account_index_display_name_asc_idx;
drop index account_index_display_name_desc_idx;
drop index account_index_email_asc_idx;
drop index account_index_email_desc_idx;
drop index account_index_username_idx;
drop index account_index_account_updated_asc_idx;
drop index account_index_account_updated_desc_idx;
drop index account_index_created_asc_idx;
drop index account_index_created_desc_idx;
create index account_index_account_updated_idx
    on account_index (account_updated_at desc nulls last, user_id desc);
create index account_index_created_idx on account_index (created_at desc nulls last, user_id desc);
