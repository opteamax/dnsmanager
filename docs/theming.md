# Whitelabelling

Colours, typography and logos are data. Changing them takes effect
immediately — no rebuild, no redeploy, no fork.

*Administration → Appearance.*

## What a theme holds

| Group | Fields |
| --- | --- |
| Identity | Product name, tagline |
| Logos | Light logo, dark logo (PNG, JPEG, GIF or WebP), favicon (ICO or PNG) |
| Colours | Background, surface, text, muted, accent, accent text, border, success, warning, danger |
| Typography | Font stack, heading transform, heading letter-spacing, corner radius |
| Escape hatch | Custom CSS, injected last |

Each field becomes a CSS custom property on `:root`, and the entire stylesheet
is written against those properties. There is no hard-coded brand anywhere in
the source.

Only serve fonts and logos you are licensed for. The default theme uses system
fonts, which are always safe.

> **Do not name Helvetica in a font stack.** Where it is absent — every Linux
> desktop — fontconfig answers with a substitute, and on common setups that
> substitute is a *serif* face. A stack reading
> `"Helvetica Neue", Helvetica, Arial, sans-serif` then renders as the exact
> opposite of what it says, and the `sans-serif` at the end never gets a turn
> because the substitution counts as a match. Lead with `system-ui` instead.

## Themes as files

A theme can be exported, kept in a deployment repository and applied on
install — logos travel base64-encoded inside the same file:

```bash
docker compose exec web python manage.py load_theme --dump "Default" > theme.json
docker compose exec -T web python manage.py load_theme - --activate < theme.json

# What deployment automation should use: applies the file the first time and
# never again, so edits made in the interface survive the next deploy.
docker compose exec -T web python manage.py load_theme - --activate --create-only < theme.json
```

A theme file is a *starting point*. The appearance editor is where a theme is
maintained, so automation applies the file with `--create-only`; without it,
every deploy silently reverts whatever was changed in the interface.

Several themes can exist side by side; exactly one is active. Switching is one
click, which makes it easy to show a customer their own branding on a shared
staging instance.
