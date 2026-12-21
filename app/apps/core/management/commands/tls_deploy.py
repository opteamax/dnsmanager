"""Regenerate the web server's TLS configuration from what is on disk.

Run on every container start. The generated server blocks are artefacts of the
version that wrote them, so after an upgrade they have to be rewritten before
nginx reads them again — and a block that no longer matches the current
template is exactly the kind of thing that stops nginx from starting at all.
"""

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Rewrite the generated nginx server blocks and request a reload."

    def handle(self, *args, **options):
        from apps.tls import nginx

        count = nginx.deploy()
        self.stdout.write(f"wrote {count} TLS server block(s)")
