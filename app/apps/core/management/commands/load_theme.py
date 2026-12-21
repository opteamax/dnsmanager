"""Import and export themes as JSON.

Themes are data, not code — which is what makes the product whitelabel. This
command is how a theme travels: exported from a staging instance, kept in a
deployment repository, applied on install. Logos are carried as base64 so a
theme is a single file.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand, CommandError

IMAGE_FIELDS = ("logo_light", "logo_dark", "favicon")


class Command(BaseCommand):
    help = "Load a theme from a JSON file (or dump one with --dump)."

    def add_arguments(self, parser):
        parser.add_argument("path", nargs="?", help="JSON file, or - for stdin.")
        parser.add_argument("--activate", action="store_true",
                            help="Make the loaded theme the active one.")
        parser.add_argument(
            "--create-only", action="store_true",
            help="Leave an existing theme of that name untouched. What deployment "
                 "automation should use: the file is a starting point, and the "
                 "interface is where the theme is actually maintained.",
        )
        parser.add_argument("--dump", metavar="NAME",
                            help="Write the named theme as JSON to stdout instead.")

    def handle(self, *args, **options):
        from apps.core.models import Branding

        if options["dump"]:
            self._dump(Branding, options["dump"])
            return

        if not options["path"]:
            raise CommandError("Give a JSON file to load, or use --dump NAME.")

        raw = (sys.stdin.read() if options["path"] == "-"
               else Path(options["path"]).read_text(encoding="utf-8"))
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CommandError(f"That file is not valid JSON: {exc}") from exc

        name = data.get("name")
        if not name:
            raise CommandError("The theme needs a 'name'.")

        images = {field: data.pop(field, None) for field in IMAGE_FIELDS}
        data.pop("is_active", None)

        valid = {f.name for f in Branding._meta.get_fields()}
        unknown = set(data) - valid
        if unknown:
            # A typo in a colour key would otherwise be applied as "no change",
            # which looks like the theme file being ignored.
            raise CommandError(f"Unknown theme fields: {', '.join(sorted(unknown))}")

        existing = Branding.objects.filter(name=name).first()
        if existing and options["create_only"]:
            # Re-applying the file on every deploy would silently undo every
            # change made in the appearance editor — which is where a theme is
            # meant to be edited. Reported rather than done quietly.
            if options["activate"] and not existing.is_active:
                existing.is_active = True
                existing.save()
                self.stdout.write(f"activated the existing theme '{name}'")
            else:
                self.stdout.write(f"theme '{name}' exists; left as it is")
            return

        theme, created = Branding.objects.update_or_create(
            name=name, defaults={k: v for k, v in data.items() if k != "name"}
        )

        for field, payload in images.items():
            if not payload:
                continue
            content = base64.b64decode(payload["data"])
            getattr(theme, field).save(payload["filename"], ContentFile(content), save=False)
        theme.save()

        if options["activate"]:
            theme.is_active = True
            theme.save()

        self.stdout.write(self.style.SUCCESS(
            f"{'created' if created else 'updated'} theme '{name}'"
            f"{' and activated it' if options['activate'] else ''}"
        ))

    def _dump(self, model, name: str) -> None:
        theme = model.objects.filter(name=name).first()
        if theme is None:
            raise CommandError(f"No theme named '{name}'.")

        fields = [f.name for f in model._meta.get_fields()
                  if f.concrete and f.name not in ("id", "is_active", "created_at", "updated_at")]
        data = {field: getattr(theme, field) for field in fields if field not in IMAGE_FIELDS}
        for field in IMAGE_FIELDS:
            file = getattr(theme, field)
            if file:
                data[field] = {
                    "filename": Path(file.name).name,
                    "data": base64.b64encode(file.read()).decode(),
                }
        self.stdout.write(json.dumps(data, indent=2, ensure_ascii=False))
