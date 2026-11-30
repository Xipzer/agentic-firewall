# Design language

The rules every screen of the afw interface follows. Change this file first, then `internal/ui/static/app.css` and `app.js`. A test (`TestInterfaceKeepsItsOwnLook`) fails the build when the stylesheet breaks the parts of it a machine can check.

## 1. What the interface is for

A person glances at it, between other things, and must know in two seconds whether anything needs them. Every rule below serves that:

- **One answer per view, first.** Each view opens with one headline sentence in the state colour. Everything under it is detail.
- **Calm by default.** Nothing moves, blinks or turns red unless it needs the person.
- **Same shape, same meaning.** A shape, colour or position means one thing everywhere, so it is learnt once.
- **Plain words.** Two-word labels, detail on tap. Never jargon in a label (`SSH port 22`, not `tcp/22 dport`).

## 2. Tokens

Raw values exist only in `:root`. Everything else uses these names.

**Type.** Two faces, both Atkinson Hyperlegible (Braille Institute, OFL), shipped inside the binary so every machine shows the same letters. It was drawn so that easily confused characters differ: `0` and `O`, `1`, `l` and `I`. On a firewall most of what a person reads is addresses and times, so this matters more than looks. Its zero is slashed on purpose.

| Token | Size | Used for |
|---|---|---|
| `--t-xl` | 30 to 48 px, fluid | The headline of a view. One per view |
| `--t-l` | 24 px | Panel title, the big numbers in the tally |
| `--t-m` | 18 px | Item titles in "Needs you", panel state line |
| `--t-b` | 15.5 px | Body text, rows, section headings (bold) |
| `--t-s` | 13.5 px | Second lines, addresses, captions, keys |
| `--t-xs` | 11.5 px | Numbers inside coverage squares, the count on Now |

`--sans` for words, `--mono` for anything a person might copy: addresses, hardware addresses, commands.

**Space.** A 4 px step: `--s1` 4, `--s2` 8, `--s3` 12, `--s4` 16, `--s5` 24, `--s6` 32. Sections are `--s6` apart. A row is at least `--row` (46 px). A control is `--tap` high: 34 px with a mouse, 44 px on a phone.

**Colour.** Paper and ink, plus three states. There is no brand colour.

| Token | Means |
|---|---|
| `--block` red | afw blocked it, or it needs you now, or afw cannot cover it |
| `--slow` amber | Slowed, partly, or worth a look soon |
| `--fine` green | Confirmed good: healthy, handled, locked by you, protected |
| `--mute` | Watching, off, nothing to do |
| `--rule`, `--wash` | Hairlines between rows, hover |

Colour is never the only signal: the mark's fill says the same thing for anyone who cannot tell red from green.

## 3. The mark

One small square, 12 px, on every line that has a state.

| Fill | Means |
|---|---|
| Solid | afw acted fully (blocked), or it is confirmed (healthy, trusted by proof, locked) |
| Half, filled from the bottom | afw acted partly (slowed), or it is partly covered |
| Hollow | afw is only watching, or there is nothing to do |
| Hatched | "Would have": blocking is off, so this was recorded, not done |

The colour of the mark carries the tone (red, amber, green, grey), the fill carries how far it went. The headline uses the same mark at 24 px. Pictograms (Phosphor, bold) name the kind of attack and nothing else; they never show state.

## 4. Layout

- **The page is a ruled ledger, not cards.** No boxes around groups. A section is a heading, a 1 px ink rule, then rows separated by hairlines.
- **One row grammar.** Every list is the same grid: `mark | subject | detail | end`. Subject and detail use the shared column tokens `--c-subject` (1 fr) and `--c-detail` (1.6 fr), so columns line up between sections and between views. Extra leading columns (the time in Activity) go before the mark.
- **A second line** under a subject or detail is `small`, `--t-s`, muted.
- **Amounts** are a 4 px track with a fill in the state colour (`.bar`). Striped means the evidence could be faked. Time left is a short bar (`.bar.short`, 56 px) beside the words "35 min left", draining as time runs out.
- **The panel** opens from the right over any view for one address or device. It is titled by what the thing is: a device by its name, with its address and hardware address on the line below; an outside address by the address itself. Its state comes next, then what the person can do, then evidence, then history.
- **History** reads newest first. The same decision repeated is one line with "N times since", and afw's second looks are folded into the decision they belong to.
- Width is 1040 px at most. Under 700 px the views move to a bottom bar and rows wrap to two lines; the mark and the end column stay put.

## 5. Actions

Three weights, and only three:

| Weight | Looks like | When |
|---|---|---|
| **Go** | Filled ink | The one thing the person should do now. At most one per item |
| **Outlined** | Ink outline; red outline for a destructive action | Real choices of equal standing |
| **Text** | Underlined words | Everything secondary, every row action that is not the recommended one, and Cancel |

In a list, an action is text unless afw recommends it for that row; then it is outlined. That is why "Lock" is outlined on an admin port open to the internet and text on a web port.

Risky actions take two presses in place: the label changes to a filled "Yes, …" with a Cancel beside it. Cutting off a critical device or removing all rules also needs a typed word. There are no pop-up dialogs.

## 6. Words

- Headlines are a sentence with a full stop: "4 things need you.", "afw is healthy."
- Say what happened, then what the person can do. Never blame, never alarm beyond the facts.
- Numbers are digits. Times are 24-hour local; past days by name ("Yesterday 23:58").
- "Could be faked" is always shown next to evidence an attacker could forge.

## 7. Never

Enforced by the build: accent stripes on one edge of a box, pill shapes and soft rounded cards, spaced capitals, shadows and glows, frosted glass, stock purple or blue accents, raw colours, type sizes or font names outside `:root`, fonts loaded from another site, and any way for the page to write HTML.

By review: tinted icon chips, identical card grids, icons that show state, animation that is not a direct response to the person, empty states with a centred icon in a dashed box, and anything decorative that carries no information.

## 8. Adding something

1. Can it be a row in an existing list? Then it is a row.
2. Does it have a state? Then it has a mark, and the mark means what section 3 says.
3. Does it need a new size, colour or space? Add a token here first, with what it is for, and only if no existing token fits.
4. Regenerate the previews (`lab/screenshots.sh`) and look at all of them, light and dark, wide and phone, before calling it done.

## 9. Review log

**30 Nov 2026.** Xipz said the interface looked "chopped". Causes found:

- No typeface was shipped, so each machine fell back to its own (DejaVu on most Linux desktops), which is wide and heavy at these sizes and made addresses look cramped. Fixed by shipping Atkinson Hyperlegible (52 KB for both faces).
- The half-filled mark was 11 px with a 1.5 px border, so the fill landed between pixels and looked broken. Now 12 px with a 2 px border and a 4 px fill.
- Time left was drawn as a red line along the bottom of a row, which read as a broken rule. Now a short bar beside the time.
- Coverage squares that were partly covered were split in two colours, and their counts sat on the split. Now colour is what afw can do and fill is whether it was seen.
- The device panel was titled with an address, said "Not restricted" above "Not trusted", and repeated the same history line four times. Now titled by the device, one state line, repeated lines folded.
- Columns started at different places in each list. Now every list shares the same two column widths.
- Sizes were set ad hoc (13 sizes in use). Now six.

Still open: the light theme's amber is dull, and the interface has still only been checked from screenshots, never used by a person on a real network.
