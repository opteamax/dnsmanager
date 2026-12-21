from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("zones", "0005_nameserverset_primary_hostname_and_more"),
    ]

    operations = [
        migrations.AlterField(
            model_name="zoneimport",
            name="state",
            field=models.CharField(
                choices=[
                    ("parsed", "Parsed — waiting for confirmation"),
                    ("applied", "Applied"),
                    ("queued", "Waiting for approval"),
                    ("failed", "Failed"),
                    ("discarded", "Discarded"),
                ],
                default="parsed",
                max_length=16,
            ),
        ),
    ]
