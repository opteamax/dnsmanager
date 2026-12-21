"""Template context that every page needs."""

from django.utils.safestring import mark_safe

from apps.core.models import Branding


def _as_stylesheet(css: str):
    """Return CSS that is safe to drop into a <style> element, unescaped.

    Django escapes template variables for HTML, which is right everywhere else
    and wrong here: inside <style> the browser does not decode entities, so an
    escaped quote arrives in the stylesheet as the literal text `&quot;` and
    every font family with a space in its name — "Segoe UI", "Noto Sans" —
    becomes an unparseable rule that is skipped.

    The one thing that must not survive is a closing tag: `</style>` would end
    the element and let the rest be parsed as HTML. Nothing else in CSS can
    escape a <style> element, so neutralising that sequence is enough.
    """
    return mark_safe(css.replace("</", "<\\/"))


def branding(request):
    """Expose the active theme to every template.

    Cheap by design — one row, cached per request — because the base template
    needs it on literally every page.
    """
    if not hasattr(request, "_dnsmanager_branding"):
        request._dnsmanager_branding = Branding.active()
    theme = request._dnsmanager_branding
    return {
        "branding": theme,
        "product_name": theme.product_name,
        "theme_css_variables": _as_stylesheet(theme.as_css_variables()),
        "theme_custom_css": _as_stylesheet(theme.custom_css or ""),
    }
