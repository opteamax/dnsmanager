from hashlib import sha256

from django.db import migrations, models
from django.db.models.functions import Length


def fill_hashes(apps, schema_editor):
    LegacyRecordId = apps.get_model("api", "LegacyRecordId")
    batch = []
    for row in LegacyRecordId.objects.iterator():
        row.ref_hash = sha256(row.record_ref.encode()).hexdigest()
        batch.append(row)
        if len(batch) == 500:
            LegacyRecordId.objects.bulk_update(batch, ["ref_hash"])
            batch = []
    LegacyRecordId.objects.bulk_update(batch, ["ref_hash"])


def drop_long_refs(apps, schema_editor):
    # They do not fit the old column. An id is handed out again when its
    # record is next listed, so only an id a client still holds is lost.
    (apps.get_model("api", "LegacyRecordId").objects
     .annotate(ref_length=Length("record_ref")).filter(ref_length__gt=512).delete())


class Migration(migrations.Migration):

    dependencies = [
        ("api", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="legacyrecordid",
            name="ref_hash",
            field=models.CharField(editable=False, max_length=64, null=True),
        ),
        migrations.AlterField(
            model_name="legacyrecordid",
            name="record_ref",
            field=models.TextField(),
        ),
        migrations.RunPython(fill_hashes, drop_long_refs),
        migrations.AlterField(
            model_name="legacyrecordid",
            name="ref_hash",
            field=models.CharField(editable=False, max_length=64, unique=True),
        ),
    ]
