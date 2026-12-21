from django.db import migrations, models


def encrypt_secrets(apps, schema_editor):
    from apps.core.crypto import encrypt

    User = apps.get_model("accounts", "User")
    for user in User.objects.exclude(totp_secret="").only("pk", "totp_secret").iterator():
        User.objects.filter(pk=user.pk).update(totp_secret_encrypted=encrypt(user.totp_secret))


def decrypt_secrets(apps, schema_editor):
    from apps.core.crypto import decrypt

    User = apps.get_model("accounts", "User")
    rows = User.objects.exclude(totp_secret_encrypted="").only("pk", "totp_secret_encrypted")
    for user in rows.iterator():
        secret = decrypt(user.totp_secret_encrypted)
        if not secret:
            # The older version takes an empty secret for "no second factor"
            # and would let this account in with its password alone.
            raise RuntimeError(
                f"The TOTP secret of user {user.pk} was encrypted with another SECRET_KEY. "
                "Restore that key, or reset the second factor (manage.py "
                "reset_second_factor), before migrating back."
            )
        User.objects.filter(pk=user.pk).update(totp_secret=secret)


class Migration(migrations.Migration):

    dependencies = [
        ("accounts", "0002_user_totp_last_step"),
    ]

    operations = [
        migrations.AddField(
            model_name="user",
            name="totp_secret_encrypted",
            field=models.TextField(blank=True, default="", editable=False),
            preserve_default=False,
        ),
        migrations.RunPython(encrypt_secrets, decrypt_secrets),
        migrations.RemoveField(model_name="user", name="totp_secret"),
    ]
