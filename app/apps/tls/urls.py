from django.urls import path

from apps.tls import views

app_name = "tls"

urlpatterns = [
    path("admin-area/tls/", views.certificate_list, name="list"),
    path("admin-area/tls/redeploy/", views.redeploy, name="redeploy"),

    path("admin-area/tls/accounts/new/", views.account_edit, name="account_create"),
    path("admin-area/tls/accounts/<int:account_id>/", views.account_edit, name="account_edit"),
    path("admin-area/tls/accounts/<int:account_id>/register/", views.account_register,
         name="account_register"),

    path("admin-area/tls/new/", views.certificate_create, name="create"),
    path("admin-area/tls/<int:certificate_id>/", views.certificate_detail, name="detail"),
    path("admin-area/tls/<int:certificate_id>/edit/", views.certificate_edit, name="edit"),
    path("admin-area/tls/<int:certificate_id>/issue/", views.certificate_issue, name="issue"),
    path("admin-area/tls/<int:certificate_id>/csr/", views.certificate_csr, name="csr"),
    path("admin-area/tls/<int:certificate_id>/csr/download/", views.certificate_download_csr,
         name="csr_download"),
    path("admin-area/tls/<int:certificate_id>/download/", views.certificate_download,
         name="download"),
    path("admin-area/tls/<int:certificate_id>/upload/", views.certificate_upload,
         name="upload"),
    path("admin-area/tls/<int:certificate_id>/default/", views.certificate_set_default,
         name="set_default"),
    path("admin-area/tls/<int:certificate_id>/delete/", views.certificate_delete,
         name="delete"),
]
