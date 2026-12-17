# UI/UX Design Rationale

## Design Philosophy

GridShield's dashboard follows **security-console design principles** — the same principles used in production SIEM and SOC tools:

1. **Information hierarchy:** Critical information (tamper count, relay state) is in the top KPI row, always visible without scrolling.
2. **Severity color coding:** Four distinct colors (red/amber/blue/green) are used exclusively for severity badges and consistent throughout all views. Colors are WCAG AA compliant against the dark background.
3. **Low cognitive load during triage:** The events table is designed for rapid scanning — severity badge first, monospace message text, source identifier, risk score mini-bar.
4. **Dark theme:** Deep navy background reduces eye strain during extended SOC monitoring sessions. This is the standard in security tooling (Splunk, Kibana, Chronicle).

## Color System

| Color | Variable | Use |
|---|---|---|
| Red `#ff5572` | `--red` | CRITICAL severity, relay OFF state |
| Amber `#f7c242` | `--amber` | HIGH severity |
| Blue `#4a9eff` | `--blue` | MEDIUM severity, primary actions |
| Green `#4edd95` | `--green` | LOW severity, relay ON state, system operational |
| Cyan `#38d9c8` | `--cyan` | Navigation active state, eyebrows, links |
| Purple `#9b7af8` | `--purple` | HIGH alert KPI card accent |

## Layout Structure

- **Sidebar (248px fixed):** Navigation, brand, status indicator, logout. Fixed to avoid scroll-jank on the main content.
- **Topbar (58px sticky):** Breadcrumb, logged-in user pill, live clock. Blurred glass morphism effect using `backdrop-filter`.
- **KPI grid:** CSS `auto-fit` grid, minimum 180px per card. Scales from 2 columns on mobile to 6 on wide screens.
- **Panels row:** 2-column grid on desktop, single column below 1024px.

## Typography Choices

- **UI text:** Inter / system-ui — clean, legible at 13–14px.
- **Monospace (event messages, source IDs, code):** `ui-monospace` → Cascadia Code → Consolas — aids pattern recognition in log data.
- **Eyebrows (section labels):** 10px, letter-spacing 1.5–2px, uppercase, `--cyan` color — common SOC dashboard pattern for section headers.

## XSS Prevention

All server-sourced strings are passed through `escHtml()` before DOM insertion via `innerHTML`. This includes: event messages, source names, usernames, and all chart labels. Severity values are from a fixed server-side enum and do not need escaping, but are escaped anyway for defense in depth.

## Accessibility

- ARIA labels on the sidebar toggle button, event drawer dialog, and filter inputs.
- `aria-live="polite"` on the login error message.
- Focus management: Escape key closes the event detail drawer.
- Color is not the only indicator — severity badges also include the text label.

## Mobile Responsiveness

The sidebar collapses off-screen on viewports < 768px and can be toggled with the hamburger button in the topbar. The KPI grid collapses to 2 columns. All filter controls stack vertically. The events table scrolls horizontally on narrow screens.
