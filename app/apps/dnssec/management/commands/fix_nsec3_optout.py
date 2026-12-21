"""Clear the opt-out flag of zones signed with narrow NSEC3.

Such zones were signed with the flag set by mistake. It makes a zone say less
than it could about names that do not exist. Opt-out is a legitimate choice
without narrow, so other zones are only touched when they are named.
"""

from django.core.management.base import BaseCommand, CommandError

from apps.core import audit
from apps.pdns.client import canonical, get_client


class Command(BaseCommand):
    help = "List zones signed with narrow NSEC3 and the opt-out flag; --fix clears the flag."

    def add_arguments(self, parser):
        parser.add_argument("zones", nargs="*", help="only these zones, narrow or not")
        parser.add_argument("--fix", action="store_true", help="change them")

    def handle(self, *args, zones=(), fix=False, **options):
        client = get_client()
        names = [canonical(name) for name in zones] or [
            zone["name"] for zone in client.list_zones() if zone.get("dnssec")]

        found = failed = 0
        for name in names:
            try:
                data = client.get_zone(name, with_records=False)
                before = data.get("nsec3param") or ""
                fields = before.split()
                if len(fields) != 4 or fields[1] != "1" or not (zones or data.get("nsec3narrow")):
                    continue
                found += 1
                after = " ".join([fields[0], "0", *fields[2:]])
                if fix:
                    client.update_zone(name, nsec3param=after,
                                       nsec3narrow=bool(data.get("nsec3narrow")))
                    client.rectify(name)
                    audit.record("update", "dnssec", summary=f"NSEC3 opt-out cleared for {name}",
                                 zone=name, before={"nsec3param": before},
                                 after={"nsec3param": after})
                self.stdout.write(f"{name}: {before} -> {after}")
            except Exception as exc:
                failed += 1
                self.stderr.write(f"{name}: {exc}")
        self.stdout.write(f"{found} zone(s) {'changed' if fix else 'to change, use --fix'}")
        if failed:
            raise CommandError(f"{failed} zone(s) could not be checked or changed")
