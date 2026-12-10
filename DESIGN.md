---
name: ZERQON
description: A local vulnerability scanner with a glass-over-graphite operator console and a mono-typed evidence trail.
colors:
  primary: "#d4d4d8"
  primary-hover: "#f4f4f5"
  on-primary: "#171717"
  accent: "#e5e5e5"
  neutral-bg: "#171717"
  neutral-surface: "#1f1f1f"
  neutral-border: "#333333"
  neutral-text: "#e7e7e7"
  neutral-muted: "#b4b4b4"
  glass-panel: "rgba(31, 31, 31, 0.5)"
  glass-rail: "rgba(31, 31, 31, 0.62)"
  glass-strong: "rgba(31, 31, 31, 0.74)"
  glass-soft: "rgba(47, 47, 47, 0.45)"
  input-bg: "rgba(23, 23, 23, 0.5)"
  signal-ok: "#4ead83"
  signal-critical: "#dc6262"
  signal-high: "#e58a45"
  signal-medium: "#d6a64f"
  signal-low: "#5b9bd5"
  signal-info: "#8493a8"
typography:
  display:
    fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "clamp(30px, 3.6vw, 44px)"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-0.015em"
  headline:
    fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "20px"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.015em"
  title:
    fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "17px"
    fontWeight: 700
    lineHeight: 1.3
    letterSpacing: "0em"
  body:
    fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: 1.55
    letterSpacing: "0em"
  label:
    fontFamily: "JetBrains Mono, Cascadia Code, Consolas, ui-monospace, monospace"
    fontSize: "11px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "0.06em"
  mono:
    fontFamily: "JetBrains Mono, Cascadia Code, Consolas, ui-monospace, monospace"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "0em"
rounded:
  sm: "8px"
  md: "12px"
  pill: "999px"
spacing:
  xs: "6px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  control-height: "42px"
  control-inline: "15px"
  rail-expanded: "248px"
  rail-collapsed: "64px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.sm}"
    padding: "12px 34px"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.sm}"
    padding: "12px 34px"
  button-secondary:
    backgroundColor: "{colors.glass-soft}"
    textColor: "{colors.neutral-text}"
    rounded: "{rounded.sm}"
    padding: "8px 14px"
  button-danger:
    backgroundColor: "rgba(220, 98, 98, 0.12)"
    textColor: "{colors.signal-critical}"
    rounded: "{rounded.sm}"
    padding: "8px 12px"
  input-field:
    backgroundColor: "{colors.input-bg}"
    textColor: "{colors.neutral-text}"
    rounded: "{rounded.sm}"
    height: "42px"
    padding: "10px 15px"
  panel:
    backgroundColor: "{colors.glass-panel}"
    rounded: "{rounded.md}"
  chip:
    backgroundColor: "rgba(161, 161, 161, 0.08)"
    textColor: "{colors.neutral-muted}"
    rounded: "{rounded.pill}"
    padding: "3px 9px"
  nav-item:
    backgroundColor: "transparent"
    textColor: "{colors.neutral-muted}"
    rounded: "{rounded.sm}"
    height: "34px"
  nav-item-active:
    backgroundColor: "rgba(212, 212, 216, 0.10)"
    textColor: "{colors.neutral-text}"
    rounded: "{rounded.sm}"
    height: "34px"
---

# Design System: ZERQON

## Overview

**Creative North Star: "The Glass Instrument"**

ZERQON looks like a piece of laboratory hardware that happens to be software: a graphite panel of smoked glass, instrument-grade labels, and a single silver readout. The console is not a dashboard that decorates numbers; it is an evidence surface. Every screen answers one question — what did the scanner prove, and what is the proof? — and the visual system keeps that question in the foreground by removing chroma from everything that is not a verdict.

The chrome is deliberately quiet. Two near-neutral greys carry all structure, a desaturated silver carries the single primary action, and colour appears only where the machine has an opinion: severity, status, pass/fail. Typography splits along the same seam — human prose in Inter, machine data in JetBrains Mono — so a target URL, a hash, a token count, or a timestamp reads as data at a glance.

Depth comes from a single translucent layer over two slow-drifting aurora blobs. Panels are glass at 50% opacity, the rail is 62%, drawers and modals are 74%. There is exactly one shadow, and it is ambient rather than structural. The result is a surface that feels lit from behind rather than stacked, and it never competes with the red/amber/blue of a finding.

**Key Characteristics:**
- Graphite-on-graphite dark theme with a complete light counterpart.
- Chroma reserved for verdicts and status; the primary action is silver.
- Inter for prose, JetBrains Mono for anything the machine produced.
- One translucent glass layer, one ambient shadow, no nested elevation.
- 248px navigation rail (64px when collapsed), content on an 8px rhythm.
- Tables as the primary reading surface; page headers as the primary orientation cue.

## Colors

A near-monochrome graphite palette in which saturation is a signal, not a style.

### Primary
- **Instrument Silver** (#d4d4d8): the single primary action — "Queue task", "Run campaign", the landing CTA. It is the brightest large-filled surface on any screen and is used once per view.
- **Instrument Silver Bright** (#f4f4f5): hover state of the primary action only.
- **Readout Graphite** (#171717): text placed on silver; never used as a fill on top of silver.

### Secondary
- **Verdict Red** (#dc6262): critical findings, failed and cancelled runs, destructive actions (`Stop`, delete).
- **Verdict Amber** (#e58a45): high severity and suspected findings.
- **Verdict Ochre** (#d6a64f): medium severity, warnings, compliance notices.
- **Verdict Blue** (#5b9bd5): low severity and filtered results.
- **Verdict Slate** (#8493a8): informational and inconclusive verdicts.
- **Verified Green** (#4ead83): confirmed findings, completed runs, the live dot.

### Neutral
- **Console Base** (#171717): the app background behind everything.
- **Panel Graphite** (#1f1f1f): the base tone of the glass fills and the collapsed option list.
- **Hairline** (#333333): every border and divider in the dark theme.
- **Ink** (#e7e7e7): body and heading text.
- **Muted Ink** (#b4b4b4): labels, captions, secondary metadata, placeholder text.
- **Smoke** (rgba(31, 31, 31, 0.5) → 0.74): the four glass steps — panel, rail, strong (drawers/modals), float (toasts).

The light theme is a full inversion of the same roles, not a separate palette: base #f4f4f2, panel #ffffff, hairline #d8d8d4, ink #1d1d1b, muted #63635e, and darkened signal hues that hold contrast on white.

### Named Rules
**The Signal-Only Chroma Rule.** Saturation is permitted only where the scanner is reporting a verdict, a severity, or a run status. Navigation, panels, headings, and buttons stay grey. If a new element needs colour to be noticed, it needs hierarchy instead.

**The One Silver Rule.** Exactly one filled silver control may appear per screen. A second primary button is a hierarchy bug, not a style choice.

## Typography

**Display Font:** Inter (with system-ui, -apple-system, Segoe UI fallbacks)
**Body Font:** Inter (same stack)
**Label/Mono Font:** JetBrains Mono (with Cascadia Code, Consolas, ui-monospace fallbacks)

**Character:** Inter gives the console its calm, neutral voice; JetBrains Mono is the voice of the machine. The pairing reads as a tool used by an operator who reads both — a sentence of English and a line of evidence.

### Hierarchy
- **Display** (700, clamp(30px, 3.6vw, 44px), 1.1): landing hero only. The emphasized phrase shifts to accent weight 800 with a soft glow.
- **Headline** (700, 20px, 1.25, -0.015em): every console page header (`page-head`). Paired with one 15px muted sentence, max 82ch.
- **Title** (700, 17px, 1.3): panel and section headings inside a screen, balanced with `text-wrap: balance`.
- **Body** (400, 15px, 1.55): descriptions and form prose. Table body text drops to 13px.
- **Label** (600, 11px, 0.06em, uppercase): table headers, stat labels, and section eyebrows. Section eyebrows (`.sect`) run 13px and may appear above a panel.
- **Mono** (400, 13px): targets, URLs, IDs, headers, payloads, timestamps, counts, and any value the operator may need to copy verbatim.

### Named Rules
**The Machine-Data Rule.** If a human might copy it, diff it, or paste it into `curl`, it is set in mono. A URL in Inter is a mistranslation.

**The One Sentence Rule.** A page header carries one muted sentence that says what the page is for. No second paragraph, no feature list.

## Layout

The console is a two-column shell: a fixed navigation rail and a scrolling content column. The rail is 248px expanded and 64px collapsed (below 900px it collapses to the icon rail); content takes the remaining width with 18px top / 24px side / 20px bottom padding and an 8px-based rhythm.

Screens follow a fixed vertical grammar: page header (title + one-line description + right-aligned actions), then stats or a form panel, then the primary table or list. Grids use `gap: 12px` and collapse to a single column at 760px; stat cards auto-fit at a 170px minimum. Forms put related fields side by side above 760px and stack below it.

Tables are the dominant reading surface: full-bleed inside their panel, 14px horizontal cell padding, 11px uppercase headers, one hairline per row, no outer border on the table itself. Long unbreakable values (URLs, failure reasons) wrap rather than scroll horizontally.

## Elevation & Depth

A hybrid: one translucent layer over a static aurora, plus a single ambient shadow. Panels, the rail, drawers, modals, and toasts are glass fills with `backdrop-filter: blur(6–10px) saturate(120%)`; the aurora behind them is two very low-opacity radial blobs (indigo-tinted primary, teal-tinted accent) that drift on 64s and 80s loops. There is no nested elevation — a panel inside a panel does not get a stronger fill, and no component stacks two shadows.

### Shadow Vocabulary
- **ambient** (`box-shadow: 0 6px 18px rgba(0, 0, 0, 0.28)`): the only shadow token. Used on panels, primary buttons, terminals, and floating surfaces. In the light theme it drops to `rgba(0, 0, 0, 0.10)`.

### Named Rules
**The One Shadow Rule.** Depth is expressed by the glass opacity step (0.5 → 0.62 → 0.74), not by a second shadow. Adding a shadow to a nested element is how this system starts to look like a generic dashboard.

**The Calm Aurora Rule.** The background motion is slow enough to be felt, not watched — 64s and 80s loops at 6% opacity, disabled entirely under `prefers-reduced-motion`.

## Shapes

Two radii and a pill. Panels, terminals, and drawers take 12px; controls, chips-adjacent buttons, inputs, and nav items take 8px; status chips, badges, pill rows, and the search key take 999px. Borders are always 1px and always translucent — a hairline at 0.9 alpha for structure, 0.28 alpha for emphasis on hover.

Corners are soft but not playful: 12px on a 1200px-wide panel reads as machined, not rounded. Nothing is clipped, chamfered, or notched.

### Named Rules
**The Two-Radius Rule.** 12px for surfaces, 8px for controls. A third radius value is a bug unless it is a pill.

## Components

### Buttons
- **Shape:** 8px radius (`--radius-sm`), no border on the primary, 1px hairline on secondary and danger.
- **Primary:** silver fill on graphite text, 12px × 34px padding, 700 weight, letter-spacing 0.02em, ambient shadow.
- **Hover / Focus:** hover brightens the fill and lifts 1px (`translateY(-1px)`); active returns to 0; disabled drops to 55% opacity and removes the lift and shadow.
- **Secondary:** glass-soft fill, hairline border, 8px × 14px padding, 12px text; hover switches the border to silver and the text to accent.
- **Danger:** 12%-opacity verdict-red fill with a 40%-opacity red border and red text; used for Stop and destructive row actions. Labels never wrap.

### Chips
- **Style:** 999px pill, 11px mono, 3px × 9px padding, hairline border, 8%-opacity grey fill by default.
- **State:** severity and status variants tint both text and border from the signal palette; `.on`/`.active` pills raise the fill and border. Chips are read-only reporting; they are not buttons.

### Cards / Containers
- **Corner Style:** 12px.
- **Background:** glass-panel (0.5) at rest; glass-strong (0.74) for drawers and modals.
- **Shadow Strategy:** the single ambient shadow; no hover elevation on static panels.
- **Border:** 1px hairline.
- **Internal Padding:** 14px × 16px for padded panels; tables sit flush to the panel edge and own their 10–14px cell padding.

### Inputs / Fields
- **Style:** 42px min-height, 10px × 15px padding, 8px radius, 13px text, half-transparent input background, hairline border.
- **Focus:** border shifts to silver plus a 3px `nav-active` ring; no glow, no colour.
- **Error / Disabled:** errors are text under the field in mono 12px red, never a red border; disabled inputs keep the hairline and drop to muted text.
- **Textareas:** same treatment, 90px minimum height, vertical resize only.

### Navigation
- **Style:** left rail, 248px expanded / 64px collapsed, glass-rail fill with a hairline right border. Destinations are grouped by function with 10.5px mono uppercase group labels at 72% opacity.
- **States:** 34px item height, 8px radius, muted text at rest; hover raises the fill to 5.5% white and the text to ink; active adds a 10% fill and a 28% hairline. The current page carries a 2px accent bar on the left edge; parents only tint.
- **Badges:** 18px mono pills for counts; running tasks get a pulsing 7px green dot.
- **Mobile:** below 900px the rail collapses to the 64px icon rail; the destination list is the only scroll container, so the brand, workspace switcher, live-task chip, and operator footer stay pinned.

### Tables
- **Style:** 100% width, collapsed borders, 13px body text, tabular numerals, 11px uppercase muted headers with a hairline under the head.
- **States:** rows are 11px × 14px padded with a hairline divider and no divider on the last row; clickable rows highlight at 6% grey, selected rows at 12%.
- **Empty:** the empty state lives inside the table cell as a 12.5px muted sentence — never a separate illustration block.

### Stat Panels
- **Style:** same glass panel at 14px × 16px padding; an 11px uppercase muted label above a 28px mono numeral with the unit at 13px muted.
- **Usage:** stat rows sit above the primary table and never carry colour unless the number itself is a severity count.

## Do's and Don'ts

### Do:
- **Do** keep every screen to one filled silver primary action; move everything else to secondary or ghost.
- **Do** set targets, IDs, hashes, payloads, timestamps, and counts in JetBrains Mono.
- **Do** open every console screen with a 20px page header plus exactly one muted sentence.
- **Do** use 12px for surfaces and 8px for controls; 999px only for chips, badges, and pills.
- **Do** express depth with the glass opacity step and the single ambient shadow.
- **Do** verify both themes — every new token needs a `data-theme="light"` counterpart.
- **Do** let long URLs and failure reasons wrap inside the cell rather than introducing horizontal scroll.
- **Do** respect `prefers-reduced-motion`: no aurora drift, pulsing dot, or skeleton shimmer.

### Don't:
- **Don't** introduce a brand colour. Chroma is exclusively the verdict/status language.
- **Don't** invent a second shadow, inner shadow, or stronger fill for a nested panel.
- **Don't** use red borders to signal a form error — use mono red text under the field.
- **Don't** put a second paragraph under a page header.
- **Don't** use icon fonts or package icons in new components; draw from the authored 16px icon set.
- **Don't** build a separate empty-state card when the table cell can carry the sentence.
- **Don't** send the landing hero's glow treatment into the console — the glow is landing-only.
