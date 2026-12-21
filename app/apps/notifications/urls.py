from django.urls import path

from apps.notifications import views

app_name = "notifications"

urlpatterns = [
    path("", views.channel_list, name="list"),
    path("new/<str:kind>/", views.channel_edit, name="create"),
    path("<int:channel_id>/", views.channel_edit, name="edit"),
    path("<int:channel_id>/test/", views.channel_test, name="test"),
    path("<int:channel_id>/delete/", views.channel_delete, name="delete"),
]
