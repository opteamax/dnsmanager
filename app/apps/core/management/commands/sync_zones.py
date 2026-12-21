"""Reconcile the local zone list with PowerDNS from the command line."""

from django.core.management.base import BaseCommand

from apps.core.middleware import acting_as
from apps.zones.services import sync_zone_list


class Command(BaseCommand):
    help = "Import zones that exist in PowerDNS and mark those that no longer do."

    def handle(self, *args, **options):
        with acting_as(None, source="cli"):
            result = sync_zone_list()
        self.stdout.write(self.style.SUCCESS(
            f"created {result['created']}, updated {result['updated']}, "
            f"missing from PowerDNS {result['missing']}"
        ))
