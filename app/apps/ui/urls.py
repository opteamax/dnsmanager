from django.urls import path

from apps.ui import views

app_name = "ui"

urlpatterns = [
    path("", views.zone_list, name="zone_list"),
    path("health", views.health, name="health"),
    path("profile/", views.profile, name="profile"),

    # Zones
    path("zones/new/", views.zone_create, name="zone_create"),
    path("zones/import/", views.zone_import, name="zone_import"),
    path("zones/import/batch/<int:batch_id>/", views.import_batch, name="import_batch"),
    path("zones/import/batch/<int:batch_id>/select/", views.import_batch_select,
         name="import_batch_select"),
    path("zones/import/batch/<int:batch_id>/apply/", views.import_batch_apply,
         name="import_batch_apply"),
    path("zones/import/<int:import_id>/", views.import_review, name="import_review"),
    path("zones/import/<int:import_id>/apply/", views.import_apply, name="import_apply"),
    path("zones/<int:zone_id>/", views.zone_detail, name="zone_detail"),
    path("zones/<int:zone_id>/delete/", views.zone_delete, name="zone_delete"),
    path("zones/<int:zone_id>/settings/", views.zone_settings, name="zone_settings"),
    path("zones/<int:zone_id>/settings/transfer/", views.zone_transfer_save,
         name="zone_transfer_save"),
    path("zones/<int:zone_id>/settings/assignments/<int:assignment_id>/remove/",
         views.zone_unassign, name="zone_unassign"),
    path("zones/<int:zone_id>/notify/", views.zone_notify, name="zone_notify"),
    path("zones/<int:zone_id>/secondaries/", views.zone_secondaries, name="zone_secondaries"),
    path("zones/<int:zone_id>/export/", views.zone_export, name="zone_export"),

    # Records
    path("zones/<int:zone_id>/records/new/", views.record_create, name="record_create"),
    path("zones/<int:zone_id>/records/fields/", views.record_fields, name="record_fields"),
    path("zones/<int:zone_id>/records/<str:record_ref>/edit/", views.record_edit,
         name="record_edit"),
    path("zones/<int:zone_id>/records/<str:record_ref>/schedule/", views.record_schedule,
         name="record_schedule"),
    path("zones/<int:zone_id>/schedules/<int:schedule_id>/cancel/", views.schedule_cancel,
         name="schedule_cancel"),
    path("zones/<int:zone_id>/records/<str:record_ref>/delete/", views.record_delete,
         name="record_delete"),

    # Split horizon
    path("zones/<int:zone_id>/split/", views.split_horizon_list, name="split_horizon"),
    path("zones/<int:zone_id>/split/new/", views.split_horizon_edit, name="split_create"),
    # Delete first: as a path, the name would otherwise swallow "name/A".
    path("zones/<int:zone_id>/split/<path:name>/<str:query_type>/delete/",
         views.split_horizon_delete, name="split_delete"),
    path("zones/<int:zone_id>/split/<path:name>/<str:query_type>/", views.split_horizon_edit,
         name="split_edit"),

    # Reverse DNS
    path("reverse/", views.reverse_list, name="reverse_list"),
    path("reverse/<int:zone_id>/", views.reverse_zone, name="reverse_zone"),
    path("reverse/ptr/save/", views.ptr_save, name="ptr_save"),
    path("reverse/ptr/delete/", views.ptr_delete, name="ptr_delete"),

    # DNSSEC
    path("zones/<int:zone_id>/dnssec/", views.dnssec_view, name="dnssec"),
    path("zones/<int:zone_id>/dnssec/enable/", views.dnssec_enable, name="dnssec_enable"),
    path("zones/<int:zone_id>/dnssec/disable/", views.dnssec_disable, name="dnssec_disable"),
    path("zones/<int:zone_id>/dnssec/keys/<int:key_id>/", views.dnssec_key_action,
         name="dnssec_key_action"),
    path("zones/<int:zone_id>/dnssec/ds/", views.dnssec_ds_confirm, name="dnssec_ds_confirm"),
    path("zones/<int:zone_id>/dnssec/rollover/", views.dnssec_rollover, name="dnssec_rollover"),

    # Approvals and audit
    path("approvals/", views.approvals, name="approvals"),
    path("approvals/<int:request_id>/", views.approval_detail, name="approval_detail"),
    path("approvals/<int:request_id>/decide/", views.approval_decide, name="approval_decide"),
    path("audit/", views.audit, name="audit"),

    # Administration
    path("admin-area/", views.admin_home, name="admin_home"),
    path("admin-area/users/", views.user_list, name="user_list"),
    path("admin-area/users/new/", views.user_edit, name="user_create"),
    path("admin-area/users/<int:user_id>/", views.user_edit, name="user_edit"),
    path("admin-area/users/<int:user_id>/membership/", views.user_membership,
         name="user_membership"),
    path("admin-area/groups/", views.group_list, name="group_list"),
    path("admin-area/groups/new/", views.group_edit, name="group_create"),
    path("admin-area/groups/<int:group_id>/", views.group_edit, name="group_edit"),
    path("admin-area/nameserver-sets/", views.nameserver_set_list, name="nameserver_sets"),
    path("admin-area/nameserver-sets/new/", views.nameserver_set_edit,
         name="nameserver_set_create"),
    path("admin-area/nameserver-sets/<int:set_id>/", views.nameserver_set_edit,
         name="nameserver_set_edit"),
    path("admin-area/nameserver-sets/<int:set_id>/apply/", views.nameserver_set_apply,
         name="nameserver_set_apply"),
    path("admin-area/nameservers/<int:nameserver_id>/test/", views.nameserver_test_api,
         name="nameserver_test_api"),
    path("admin-area/nameserver-sets/<int:set_id>/delete/", views.nameserver_set_delete,
         name="nameserver_set_delete"),
    path("admin-area/appearance/", views.branding_edit, name="branding"),
    path("admin-area/appearance/<int:branding_id>/", views.branding_edit, name="branding_edit"),
    path("admin-area/appearance/<int:branding_id>/activate/", views.branding_activate,
         name="branding_activate"),
    path("admin-area/ipam/", views.ipam_status, name="ipam_status"),
    path("admin-area/ipam/<int:pk>/seen/", views.ipam_conflict_seen, name="ipam_conflict_seen"),
]
