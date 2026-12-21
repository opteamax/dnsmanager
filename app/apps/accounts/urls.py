from django.urls import path

from apps.accounts import views

app_name = "accounts"

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("logout/", views.logout_view, name="logout"),

    path("2fa/setup/", views.totp_setup, name="totp_setup"),
    path("2fa/qr.svg", views.totp_qr, name="totp_qr"),
    path("2fa/verify/", views.totp_verify, name="totp_verify"),
    path("2fa/disable/", views.totp_disable, name="totp_disable"),

    path("login/oidc/", views.oidc_start, name="oidc_start"),
    path("login/oidc/callback/", views.oidc_callback, name="oidc_callback"),

    path("login/saml/", views.saml_start, name="saml_start"),
    path("saml/acs/", views.saml_acs, name="saml_acs"),
    path("saml/metadata/", views.saml_metadata, name="saml_metadata"),

    path("tokens/", views.api_tokens, name="api_tokens"),
    path("tokens/<int:token_id>/revoke/", views.revoke_api_token, name="revoke_api_token"),
]
