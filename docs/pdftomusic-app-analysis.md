# PDFtoMusic.app — Reverse-Engineering Handoff Report

> **Purpose of this file.** Portable, self-contained record of a static analysis of the
> Myriad **PDFtoMusic 2.2.0** macOS application. Written so a different session, agent, or
> person can continue the work without re-deriving it. Everything below states which claims
> are **observed** from the shipped artifact and which are **inferred**.
>
> **Target (absolute):** `/Applications/PDFtoMusic.app`
> **Analysis date:** 2026-11-17
> **Analyst:** Buffy (Freebuff) with the `reverse-engineer-anything` (REA) skill loaded
> **Method:** static, no execution — `otool`, `nm`, `lipo`, `codesign`, `plutil`, `strings`,
> `xxd`, directory/format inspection. **No disassembler was run on this target** (see §11).
>
> **Engine status (updated after writing):** Ghidra 12.1.4 is installed at
> `/Users/jsph/tools/ghidra_12.1.4_PUBLIC` and verified working end-to-end through REA
> (`rea analyze` + `rea decompile` return real pseudocode). The glyph-classification path
> has since been decompiled. See §5a/§5b: classification is a **raster template OCR**, which
> corrects the vector-matching inference below. The rest of §5 is still inference.

---

## 1. TL;DR for the next agent

PDFtoMusic is a **vector-PDF optical music recognition (OMR) front-end** wrapped around
Myriad's own music engine. It does not "read notes" the way a human does. It walks the PDF
content stream, resolves every drawn glyph to a **vector outline** (Type1 / CFF / TrueType /
Type3 charproc), classifies those shapes against an internal music-symbol vocabulary, rebuilds
staff geometry (clefs → pitch, x-position → time, beams/slurs/ties → grouping), corrects the
result with a rule-driven pass, converts it into the shared Acam/Solfege score model, and then
either **plays it** (MyrSynth physical-modelling instrument synth + VirtualSinger singing
synth over CoreAudio/AudioUnit) or **exports it** (MusicXML, `.myr`, MIDI/MXL, SVG, WAV, AIFF,
MP3 via LAME, OGG, or a "Myriad Web" bundle).

The single most valuable artifact for further work is that the released binary still contains
**compiled-in debug source paths** from the developer's machine
(`/Users/didier/Developpement/{PDFToMusic,Acam64,Solfege}.src/...`), which disclose the internal
module decomposition (§4) and confirm the third-party stack (§5) without any decompilation.

---

## 2. Target identity (observed)

| Property | Value | Source |
|---|---|---|
| Bundle ID | `com.myriad.pdftomusic` | `plutil -p Contents/Info.plist` |
| Display name / version | PDFtoMusic 2.2.0 (`CFBundleVersion V2.3`) | Info.plist |
| Vendor | Myriad Software, © 2007–2026 | Info.plist, `CFBundleGetInfoString` |
| Signature code | `P2mu` (classic 4CC) | Info.plist |
| Min OS | 10.11.0 | Info.plist |
| Category / AppleScript | empty `LSApplicationCategoryType`; `NSAppleScriptEnabled = 1` | Info.plist |
| Executable | `Contents/MacOS/PDFtoMusic`, 9,569,248 bytes | `ls -la` |
| Architecture | **x86_64 only** (thin, no arm64 slice) | `file`, `lipo -archs` |
| Code signing | Hardened runtime (`flags=0x10000`), SHA-1 + SHA-256 CDHashes, embedded CMS | `codesign -dv --verbose=4` |
| Bundle size | 64 MB total (binary ≈ 9.1 MB, remainder is data) | `du -sh` |

**Practical consequence:** on Apple Silicon the app runs **only under Rosetta 2**. Any runtime
testing plan must account for that (and for hardened-runtime restrictions on debugger attach —
`task_for_pid` will require `get-task-allow` or SIP considerations).

### Bundle layout

```
Contents/
├── MacOS/PDFtoMusic              # the only executable
├── Info.plist, _CodeSignature/
├── Resources/                    # Cocoa nib + 4 localizations + icons
│   ├── MainMenu.nib              # keyed-archive nib (0x62706c697374 "bplist00")
│   └── {English,French,German,Dutch}.lproj
├── Wacam/                        # UI toolkit resources (§6)
│   ├── WAdd.rsr WInit.rsr WLang.rsr WLangUS.rsr kchr.rsr
│   ├── ClpBoard.srp, WACAM.INI, beep.brt
│   ├── Sounds/{copy,forbidden,insert,move,out,trash}.mp3
│   └── SysIcn{Question,Warning}.png
├── MyrSynth/                     # guitar/instrument synthesis data (§7.1)
│   ├── MyrSynth.cfg              # instrument→playmode mapping table
│   └── Guitars/{Bodies,Strings,Microphones,PlectrumHit,Strumming,Golpe,
│                Necks,Instruments,Languages,Skins,Pictures,Demos,Musics,Rsrc}
├── VirtualSinger/                # singing synthesis data (§7.2)
│   ├── Languages/                # 24 phoneme/language packs (eng-0, fre-0, ...)
│   ├── Voices/{Choirs,Classical,Default,Misc,Modern,Neutral,RealSinger}/*.prv
│   ├── Data/{BayesLanguage.txt, VoiceFragments.vsv, VirtualSinger*.rsr, FaSoLa.txt}
│   └── Demos/                    # per-language demo scores
├── Necks/*.nck                   # 30+ instrument tunings, plain text (§7.3)
└── PDFtoMusicDemos/              # 14 demo PDFs
```

---

## 3. Frameworks and third-party code (observed)

### System frameworks (`otool -L`)

```
AppKit, Cocoa, Foundation, CoreFoundation, CoreServices, ApplicationServices,
CoreGraphics, CoreText, ImageIO, CoreAudio, AudioToolbox, AudioUnit, CoreMIDI,
libobjc, libc++, libSystem
```

Notable **absences**: no PDFKit, no Quartz/PDFKit convenience layer, no AVFoundation, no
QuickTime, no WebKit, no AppKit-independent networking framework.

### Embedded third-party libraries (strings + debug paths)

| Library | Evidence | Role |
|---|---|---|
| **xpdf / poppler** (`DumpOutputDev.cc`) | `.xpdfrc`, `/usr/local/etc/xpdfrc` strings; module path in binary | Parses the PDF content stream into an ordered glyph/path callback stream — this is the recognition input, *not* CoreGraphics |
| **LAME 3.99.5** | `/Users/didier/Developpement/lame-3.99.5/libmp3lame/*.c`, `LAME3.99r`, `lame_init_params`, "bug in LAME encoding library" | MP3 export |
| **libcurl 7.48.0** | `CLIENT libcurl 7.48.0`, `# This file was generated by libcurl!`, cookie/`http_proxy` strings | Licence/order/update HTTP calls |
| **plutosvg + FreeType stroker** | `Acam64.src/Source/SVG/plutosvg.c`, `.../sw_ft_stroker.c` | SVG export (stroke outlining) |
| FreeType (via SVG/Font paths) | `freetypeControl`, `enableFreeType`, `disableFreeTypeHinting` | Glyph rasterisation/stroking |
| zlib, libjpeg, libpng | `zlib version`, `image/jpeg` | PDF stream decoding, image symbols |

No *third-party* OCR engine (no Tesseract/ABBYY/etc.) was found. **Correction:** Myriad ships its
own OCR (`OCRLoadMoreRecentFilter`, `OCRInputFromGrayOffscreen`, `OCRRun`) with three filter
files in `Contents/Data/OCRData/` (template and neural). See §5a/§5b.

---

## 4. Internal module map (observed — from compiled-in `__FILE__` strings)

Source roots baked into the release build:

```
/Users/didier/Developpement/PDFToMusic.src/Sources64/     (81 references)
/Users/didier/Developpement/Solfege.src/Sources64/        (15)
/Users/didier/Developpement/Acam64.src/Source/            (UI toolkit + SVG)
/Users/didier/Developpement/lame-3.99.5/                  (12)
```

### 4.1 PDF front-end (`PDFToMusic.src/Sources64`)

**Font / glyph resolution**

| File | Responsibility |
|---|---|
| `DumpOutputDev.cc` | xpdf-derived OutputDev; emits text-show and path operators in order |
| `ManageFont.c` | font selection/dispatch, per-font glyph mapping |
| `ManageType1FontFile.c` | Type 1 / PFB charstring interpreter |
| `ManageType1CFontFile.c` | CFF / Type1C outlines |
| `ManageGlyphTrueType.c` | TrueType (glyf/cmap) outlines |
| `ManageType3Font.c` | **Type 3 fonts** — PDF charprocs are executed as mini-programs |
| `DrawGlypheAdobeType.c` | "Adobe type" glyph drawing used by symbol classification |
| `PDFImageCache.c` | raster image cache for image-based symbols/icons |

**Symbol classification and score structure**

`PDFSymbol.c` (symbol identity), `PDFIcons.c` (icon tables + display),
`PDFMot.c` ("mot" = vertical slice of simultaneous events), `PDFPart.c` (staff/system),
`PDFVoice.c` (single musical line), `PDFBar.c` (barlines/measures), `PDFBeam.c`,
`PDFSlur.c`, `PDFAccidental.c`, `PDFOctaveShift.c`, `PDFBreakSymbol.c`,
`PDFChordDiagram.c`, `PDFTablature.c`, `PDFEffect.c`, `PDFObject.c`, `PDFPath.c`,
`PDFRessources.c`, `PDFDocument.c`, `PDFModifier.c`, `PDFMerge.c` (stitch systems/pages),
`PDFSymbolCorrection.c` (**post-recognition heuristic repair**),
`PDFSaveMusicXML.c`, `PDFSaveSVG.c`, plus `bezier/bezier.c`.

### 4.2 Shared score model (`Solfege.src/Sources64` + `Acam64.src`)

The same engine that powers Myriad's Harmony Assistant / Melody Assistant:

`SolItems.c` (score event model), `SolLiaison.c` + `SolLiaisonCoule.c` (ties/slurs),
`SolDynamics.c` (dynamics), `SolDiagramme.c` + `SolGrill.c` (chord diagrams / grids),
`SolText.c` (lyrics & text), `SolFXs.c` (effects/articulations), `SInstrum.c` (instruments),
`SCleGraf.c`, `SCleBat.c`, `SCvtdgit.c` (notation display / conversion utilities).

Codebase naming is **French** (`mot`, `grille`, `liaison`, `ronde/blanche/noire/croche`,
`silence`, `soupir`), which is also visible in runtime error messages (§8).

---

## 5. The recognition pipeline (observed mechanics, inferred ordering)

Each step is anchored to symbols, strings, or file names that exist in the binary. The
*sequence* is a reconstruction: it follows from the data dependencies, not from traced code.

1. **Open & page walk.** `CGPDFDocumentCreateWithURL`, `CGPDFDocumentGetNumberOfPages`,
   `CGPDFDocumentGetPage`, `CGPDFDocumentUnlockWithPassword`, `CGPDFPageGetBoxRect`,
   `CGPDFPageGetDrawingTransform`, `CGPDFDocumentAllowsPrinting` (respects the PDF's print
   permission flag). `CGContextDrawPDFPage` is used for the on-screen page view.
2. **Content-stream decode (recognition path).** The xpdf-derived `DumpOutputDev` yields
   ordered glyph draws + path segments. Text is also reachable through CoreText
   (`CTLineCreateWithAttributedString`, `CTLineGetTypographicBounds`, `CTLineGetImageBounds`)
   and CoreGraphics bitmap context for comparison/rasterisation fallbacks.
3. **Glyph → outline.** Dispatched by font type to the four back-ends. Type 3 is the important
   one for engraved music: Finale-class engravers embed music symbols as Type 3 fonts whose
   charprocs execute a `/BuildGlyph` procedure — the binary contains the literal
   `1 index /BuildGlyph get exec`, so those procedures are interpreted to recover shapes.
   Glyphs are cached (`CacheGlyphes`, `GlyphesData`, `EffacerCacheGlyphes`).
4. **Classification.** Shape → symbol identity against internal tables, with ambiguity
   diagnostics: `DetermineGlyphe : possible confusion fonte %ld caractere %c et %c`
   (French: "possible font confusion between char X and Y"). Vocabulary observed in strings:
   `clefs.G`, `clefs.F`, `noteheads.s0/s1/s2`, `accidentals.0/2/M2`, `flags.u4/d3`,
   `timesig.C44`, `rests.2/3/4`, `dots.dot`, `scripts.ufermata/mordent/arpeggio`,
   plus notehead styles `normal, cross, diamond, slash, triangle, x, square, circle-x` and
   shape-note syllables `do re mi fa so la ti`. Internal French value names: `RONDE`,
   `BLANCHE`, `SILENCE`, `SOUPIR`, `TimeSignatureNumerateur/Denominateur`.
5. **Geometry → structure.** Staff lines from path segments; clef assignment gives pitch;
   x-ordering gives time; `PDFBeam`/`PDFSlur`/`PDFAccidental`/`PDFOctaveShift`/`PDFChordDiagram`/
   `PDFTablature` attach the remaining notation; `PDFMot`→`PDFVoice`→`PDFPart`→`PDFBar` assemble
   the hierarchy; `PDFMerge` joins systems across page boundaries.
6. **Correction.** `PDFSymbolCorrection.c` applies a keyed rule table
   (`CORRECTION_KEY`, `AppliqueSymboleCorrection`, `SauveSymbolesCorrection`,
   `CvtConvertedGlyphEnBreakSymbol`, `CvtConvertedGlyphEnOctaveShift`,
   `TailleMaxGraceSeulSymbole` = max size for a lone grace note) to repair layout-induced
   misreads. Errors surface as French/English diagnostics (§8).
7. **Hand-off.** The corrected structure becomes an Acam/Solfege score, which is what playback
   and every exporter consume.

### 5a. Glyph classification — DECOMPILED (Ghidra 12.1.4 via REA, 2026-11-17)

**Supersedes the "vector-shape matching" inference in step 4 and the "no OCR engine" item
in §11.** Glyph identity is decided by a **raster template classifier**, not by comparing
outlines. Target sha256 `2dce0d649a3b853589352707f3d581b32444095b4c10915e2a2bc5dba935e079`.

`DetermineGlyphe(int fontId, bool musical, bool, bool learn, double* m, char** outline,
ConvertedGlyph* out, FILE*)` @ `0x100132f20` (evidence `ev_d5b55d6f…`):

1. **Cache lookup by outline.** `musical` → `GetGlyphFromDataBase` @ `0x1001329f0`, else
   `GetGlyphFromDataBaseText` @ `0x1000f8270`. The cache is an array of 0x48-byte records;
   a hit is decided by `CompareGlyphesAdobe(outlineA, outlineB, 1.0f)` (outline equality with
   tolerance) and copies the stored `ConvertedGlyph`. In debug/learning mode the cache is
   seeded from `ToccataBase.txt` (`%d %s %d` = id, Toccata symbol name, outline byte length,
   then hex bytes). Not shipped in the bundle; developer-side.
2. **Rasterise on miss.** `CreeOffscreenGlyphe` @ `0x100132ce0` computes the glyph bbox
   (`FastCalculeAirePageGlyphAdobe`), adds a 40-unit margin, scales so the larger side is
   ≈ 20 px when ≤ 400 units (scale 0.5) or proportional otherwise, and draws the outline
   (`DrawGlyphAdobe`) black-on-white into an **8-bit grayscale offscreen**
   (`AcamCreatePortOffscreen256GrayScaled`).
3. **Classify.** `CestQuoiCeGlyphe` @ `0x1001323d0`: `OCRInputFromGrayOffscreen` resamples the
   bitmap into the filter's window, `OCRRun` scores it, and the top result is written to
   `out->symbol` (+0x08), the runner-up to `out->alt` (+0x0C), and a **confidence =
   (score₁ − score₂)/score₁** to `out->confidence` (+0x38). Musical glyphs use
   `MusicSymbols.flt`; text glyphs use `Alphanum.flt` (code masked `& 0xfff`).
   `out->font` ← `toccataPrint` (the internal Toccata symbol font), so every recognised
   glyph is re-expressed as a Toccata code.
4. **Learn.** With `learn` set and dump/learn mode on, the new outline→symbol pair is added to
   the cache (`AddGlyphDataBase`) and optionally saved as `Glyph%d.bmp`. A confidence
   < 0.001 logs `DetermineGlyphe : possible confusion …` and dumps the bitmap
   (`SetPathDebugCollisionOCR`).

**Consequence:** the original is font-agnostic: it never needs to know a font's encoding or
glyph names, because it looks at what the glyph *looks like*. The same path handles
anonymous Type 42/TrueType subsets and Type 3 charprocs (anything `DrawGlyphAdobe` can draw).

### 5b. OCR filter files (observed, `Contents/Data/OCRData/`)

Plain-text, self-describing (`FilterBegin … FilterEnd`), generated 2025-07-08, v2.1.1 build 44:

| File | Window | Classifier | Inputs → outputs | References |
|---|---|---|---|---|
| `MusicSymbols.flt` (2.1 MB) | 20×36 | `MeanSquare` (nearest template, squared distance) | 720 → 214 classes | 1239 grayscale templates |
| `Alphanum.flt` (8.6 MB) | 24×40 | `Mixte` (templates + extra features: 967 inputs) | 967 → 150 classes | 4986 |
| `Instrument.flt` (78 KB) | 8×17 | `Neural`, 2 layers 136 → 53 | 136 → 53 | n/a; outputs are GM program groups ("Piano (0-410)" … ), i.e. maps an instrument-name feature vector to a GM family (inferred use) |

`FilterOutput` lists every class as `"French label" ToccataCode`, e.g. `"Cle sol" 38`,
`"Noire up" 113`, `"Diese" 35`, `"Silence croche 1" 228`, `"Lignes portees" 768`,
`"Slur" 4352`, plus **shape families** (`4096` vertical bar, `4097` round, `4098` rectangle/dash,
`4103` filled square …) that are disambiguated later by geometry. `32767` = unknown.
`Alphanum` entries carry a 6-char flag string (`"0010SR"`: ascender/descender/baseline class).
The template data itself is Myriad's and is **not** reproduced here.

---

## 6. UI layer — "Wacam" (observed)

Myriad's own portable widget toolkit over Cocoa, older than the PDF feature and shared with
their other products: banner string `[WACAM,(c) Myriad, 1999]`.

- Objective-C classes: `MyApplication`, `MyWindowDelegate`, `AcamCocoaWindow`, `AcamCocoaMenu`,
  `AcamPopUpButton`, `RoundWindowFrameView`, plus leftover wxWidgets-era accessors
  `wxMacColorPanelAccView`, `wxMacFontPanelAccView`.
- Menus are built from `Resources/MainMenu.nib` (keyed archive). Observed labels include
  `About…`, `New`, `Open`, `Close`, `Save`, `Save As…`, `Revert to Saved`, `Print`,
  `Check Document Now`, spelling/grammar, `Show Fonts`, `Copy Style`, `Subscript`,
  `Raise/Lower`, ligature commands — i.e. a document-based AppKit app with a text-editing UI
  (lyrics editor) wired in.
- Custom binary resources `.rsr` / `.srp`: header `00 00 01 00` + two big-endian offsets; some
  carry the owner tag `Acam` at offset 0x14 (`WInit.rsr`, `kchr.rsr`). `ClpBoard.srp` starts
  with the byte-swapped magic `TXET` (= "TEXT" little-endian) — a clipboard template resource.
- `WACAM.INI` is a Windows-style INI that **maps PC font names to Mac equivalents**
  (`Wingdings=E000`, `PT Dingbats 1=E001`, `Marlett=E003`, `Times New Roman=E100`,
  `Arial=E200`, `Courier New=E300`, …) with sections `[Fontes] [Impression] [Couleurs]
  [Bureau] [Audio]`. This is direct evidence the toolkit and its theming originated on
  Windows and were ported. Also `ModeFonteSysteme=3`, `CouleurInvert=0 192 0`, `PICT=-9982`.
- UI localization: `English/French/German/Dutch.lproj` + `WLang.rsr`; app content localization
  is separate (VirtualSinger language packs).

---

## 7. Audio and instrument data (observed formats)

Playback path: **AudioUnit** (`AudioComponentFindNext/InstanceNew`, `AudioUnitRender`,
`AudioUnitSetProperty`) + **CoreAudio** HAL (`AudioDeviceCreateIOProcID`, `AudioObjectGetPropertyData`)
+ **CoreMIDI**. Note `AudioUnitRender` + `AudioDeviceCreateIOProcID` together imply a
custom render callback, not a MusicSequence/AUGraph convenience setup (no `NewAUGraph`,
no `MusicSequence*` imports were found).

### 7.1 MyrSynth — guitar-centric physical-modelling synthesis

Data model in `Contents/MyrSynth/Guitars/`: `Bodies`, `Strings`, `Microphones`, `PlectrumHit`,
`Strumming`, `Golpe`, `Necks`, `Skins`, `Pictures`, `Instruments`, `Languages`.

- **Instruments**: `Instruments/{Banjo,Bass,Chimera,Guitar,Lute,Ukulele}/*.vph`, chunked binary,
  magic `FF 49 50 48 59` = `ÿIPHY`. Immediately visible fields:
  `isSimplifiedBody`, `name`, size-prefixed chunk headers (`BODY…`).
- **Play modes**: `*.vpl`, magic `FF 50 4C 41 59` = `ÿPLAY`, fields `isSimplifiedStrumming`,
  `material`, plus numeric parameter blocks.
- **Mapping table**: `MyrSynth.cfg` is a text database of `BeginEntry/EndEntry` records:
  `Id 2410 / Instrument "Guitar\Classical Guitar\Medium Classical Guitar.vph" /
  PlayMode "Guitar\Clean Expressive Play.vpl"` — i.e. GM-style program IDs (2410, 2480, 2510,
  2600, 2420, 2680, 2700, 2780, 2800, 2910 …) mapped onto modelled guitar instruments.
- Licensing is enforced per instrument set: *"Impossible to use this instrument: it has been
  saved with a version of MyrSynth - Guitar set that is not properly registered"*.

### 7.2 VirtualSinger — singing-voice synthesis

`Contents/VirtualSinger/`:

- `Voices/*.prv` — voice presets: `Soprano`, `Alto`, `Tenor`, `Bass`, `Sopranino`, `Gregorian`,
  `Tenor slow`, `VirtualRobert`, plus `Choirs/`, `Modern/`, `Neutral/`, `Classical/`,
  `RealSinger/`.
- `Voices/PredefVirtSing.cfg` — `Version 10 21`, `ModelsBeginV102`, model list with
  `Path "/RealSinger/Deutsch/"`, `/English/`, `/Espanol/`, `/Finnish/`, `/Francais/`,
  `/Italiano/`, `/Japanese/`, `/Latin/`, `/Occitan/`, `/Default/`.
- `Languages/` — 24 phoneme/language packs used to turn lyrics into sung phonemes:
  `aze-0 bul-0 bzh-0 cat-0 chu-0 cze-0 dut-0 eng-0 enu-0 epo-0 eus-0 fin-0 fre-0 fre-1
  ger-0 gre-0 heb-0 hun-0 ita-0 jpn-0 lat-0 lat-1 mac-0 nor-0 …` (+ `lisezmoi.txt`).
- `Data/BayesLanguage.txt` — a **statistical (Bayesian) language model** used for
  pronunciation/letter-to-phoneme disambiguation; `Data/VoiceFragments.vsv` — diphone/segment
  bank; `Data/FaSoLa.txt` — shape-note syllable table.
- Speech-synthesis fallback hooks: `NSSpeechSynthesizer` class linked, temp files
  `AMCAMSPEAK_%d+%d.aiff` written for spoken output.

### 7.3 Tunings

`Contents/Necks/*.nck` — **plain text** records (`ID 426`, `Name "10-course lute"`,
`NameFR …`), 30+ instruments: lutes (8/10-course), banjos (plectrum, tenor, 5-string G-modal /
D-alt), domra (alto/tenor), balalaika (secunda/bass), ukuleles (GCEA high-G, DGBE low-D),
dobro, dulcimers (D-A-D, D-A-A), Nashville/Open-D/Open-Dsus4 guitars.

---

## 8. Output surface (observed, from format strings)

### MusicXML (`PDFSaveMusicXML.c`)

`<!DOCTYPE score-partwise PUBLIC "-//Recordare//DTD MusicXML %s Partwise//EN" …>` — version is
a parameter. Serialsed elements observed in strings:

`<staff-layout number=…>`, `<staff-distance>`, `<staff-lines>`, `<staff-size>`,
`<staff-details print-object=…>`, `<staff-tuning line=…>`, `<measure number=… width=…>`,
`<measure-style>`, `<measure-repeat type="start|stop">`, `<beam number="%d">begin|continue|end`,
`<slur type="start|stop" number=… placement=… orientation=…>`, `<tie type="start|stop"/>`,
`<ornaments>`, `<articulations>`, `<clef number=…>`, `<clef-octave-change>`,
`<transpose>`, `<lyric number=… justify=… default-y=…>` with
`<syllabic>begin|middle|end|single`, `<note print-lyric="no">`, `<notehead>…`,
`<direction-type><rehearsal …>`, `<repeat direction="forward|backward" times=…>`,
`<sound tempo="%.2f"/>`, `<midi-instrument id="P%d-I%d">` with
`<midi-bank> <midi-channel> <midi-program> <midi-volume> <midi-panning>`,
`<played-measures>`, `<software>%s v%s (%s) - (c) Myriad - http://www.myriad-online.com</software>`.
Flags: `AllowMusicXMLExtensions`, `AlwaysCreateMusicXML`.

Debug/diagnostic comment markers exist in the output path, e.g.
`<!--===Beam #%ld [%ld,%ld]===-->`, `<!--===Slur start id #%d ==-->`,
`<!--===tie stop id #%ld ==-->`, plus a `%ld slur(s) lost` message — useful for measuring
recognition loss.

### SVG (`PDFSaveSVG.c`, plutosvg)

Per-page files (`%s page-%d.svg`, `%s_1.1.svg`) with fail-safe variants
(`%sSVGFailSafe%c%s-%d.svg`), SVG 1.1 doctype, `<glyph glyph-name=… unicode=… horiz-adv-x=…>`.
Diagnostics: `AcamSVGDisplayCustomChars : unicode '%x' not found in font '%s'`,
`AddPDFObjectsToSVG: bad kind`.

### Other exporters

- **`.myr`** — Myriad's native score format (`*.myr`, `%s.myr`).
- **MIDI**, **MXL** (compressed MusicXML), **original PDF** — embeddable into `.myr` bundles.
- **Audio**: WAV, AIFF, **MP3 (LAME)**, **OGG**; quality selector `-mw_exportQuality`;
  metronome toggle.
- **Karaoke**: `@KMIDI KARAOKE FILE` header string → lyric-carrying MIDI export.
- **"Myriad Web"** bundles: `MYRWEB`, `-mw_embedMID/MXL/MYR/Original/XML`,
  `-mw_embedAllViews`, `-mw_compressData`, `-mw_autoGroups`, `-mw_commands`, targeting
  `https://%s/cgi-bin/js.pl?myrweb`.
- Annotation/metadata stamps: `!!Myriad Annotation`,
  `!!Myriad From file '%s%s' page [%d to %d]`, `<?Myriad`.

### Batch/CLI mode

`usage: "%s" filename.pdf [options]` — full headless conversion. Observed switches include
`-lyrics`, `-sharedlyrics`, `-tuplets`, `-thinbeams`, `-clefshift`, `-timesignaturechanges`,
`-mw_displayLyrics`, `-mw_displayScore`, `-mw_exportWav`, `-mw_exportMp3`, `-mw_exportOgg`,
`-mw_exportQuality`, `-mw_metronome`, `-mw_seeKeyboard`, `-mw_embed*`, and `-register`.

---

## 9. Licensing model (observed)

- Registration input format `"x/y/z"` = `CODE` / `Name` / `Address`
  (example baked into help text: `-register "ABCD-XXXX/John Doe/2 Circular Drive"`);
  `-register` with no arguments **unregisters**.
- Stored/echoed as `PDFtoMusic licence: %s` and stamped as `% PDFtoMusic 64-bit licence`.
- Failure modes in strings: `PDFtoMusic: wrong registration number`,
  `PDFtoMusic: already registered`, `Registration expired`,
  `Serial number timed out. Please ask for a new one`,
  `FastValideLicenseGenerique : erreur inconnue`,
  `Write error : Can't install registered version, please check your disk !`,
  `Obsolete VIRTUAL SINGER registration code. Please contact sylvie@myriad-online.com`.
- Edition split: product codes `PDFS` (standard) and `PDFP` (Pro) in
  `https://www.myriad-online.com/cgi-bin/download.pl?prod=PDF[SP]&lang=…`, matching the
  `%s/PdftoMusic` vs `%s/PdftoMusicPro` data-directory paths.
- Order/licence plumbing goes through libcurl to
  `https://www.myriad-online.com/cgi-bin/store/order.pl?lang=%d&prod=%s&vers=%s`,
  `…/mailer.pl?FORCED=%s`, plus `MyriadManager{App,Myr}.cmd` helper generation.
- Preference persistence via `CFPreferencesCopyAppValue` / `NSUserDefaults`.

---

## 10. Evidence ledger

| Claim | How to re-check |
|---|---|
| Identity, version, min OS, AppleScript support | `plutil -p /Applications/PDFtoMusic.app/Contents/Info.plist` |
| x86_64-only, hardened runtime | `file Contents/MacOS/PDFtoMusic`; `lipo -archs …`; `codesign -dv --verbose=4 …` |
| Framework set (no PDFKit) | `otool -L Contents/MacOS/PDFToMusic` |
| PDF/CoreText/Audio API surface | `nm -u Contents/MacOS/PDFToMusic \| grep -E "CGPDF\|CTFont\|CTLine\|AudioUnit\|AudioDevice"` |
| Internal module map | `strings -a Contents/MacOS/PDFToMusic \| grep -oE "Sources64/[A-Za-z0-9_]+\.(c\|cc\|cpp)"` |
| Third-party stack | `strings -a … \| grep -iE "xpdf\|lame\|libcurl\|plutosvg\|freetype"` |
| Symbol vocabulary / recap errors | `strings -a … \| grep -iE "DetermineGlyphe\|Glyphe\|clefs\.\|noteheads\."` |
| MusicXML/SVG output surface | `strings -a … \| grep -E "<staff\|<beam\|<slur\|<lyric\|<software"` |
| CLI switches | `strings -a … \| grep -E "^-?mw_\|^-[a-z]+$"` |
| Licensing | `strings -a … \| grep -iE "licen\|register\|expired"` |
| Type3 `/BuildGlyph` | `strings -a … \| grep -i "BuildGlyph"` |
| UI toolkit + Windows-port evidence | `cat Contents/Wacam/WACAM.INI`; `strings -a Contents/MacOS/PDFToMusic \| grep WACAM` |
| `.vph` / `.vpl` magics | `xxd -l 64 Contents/MyrSynth/Guitars/Instruments/Guitar/Default\ Guitar.vph` |
| `.nck` are plain text | `head Contents/Necks/10-course\ lute.nck` |
| Demo PDFs are LilyPond/Emmentaler output | `strings -a "Contents/PDFtoMusicDemos/Bach BWV847.pdf" \| grep BaseFont` |

Concrete strings from the demo PDF (relevant because they show the *symbolic* font case the
recognizer is built for — real glyph names, subset-embedded CFF):

```
/BaseFont/LMZCQA+Emmentaler-18  /CharSet(/clefs.G/noteheads.s2/accidentals.0/flags.d3/timesig.C44 …)
/BaseFont/EKQPKG+Aybabtu-Regular
/BaseFont/TLYJMW+CenturySchL-Bold   (/BaseFont/QQGQYO+CenturySchL-Ital, /VXKTDR+CenturySchL-Roma)
```

---

## 11. What is NOT established

- **No decompilation of this target, hence no call graph and no pseudocode for it.** At analysis
  time no engine was available (`ghidra: GHIDRA_INSTALL_DIR is not set`; `hopper`, `ida`, `jadx`,
  `kuna` not configured) and the `rea` MCP server was not registered for client `freebuff`, so only
  CLI/static inspection ran. **Since then** a Ghidra 12.1.4 engine was installed and proven
  end-to-end (`rea analyze`, then `rea decompile` on a test binary returned correct pseudocode).
  **Update 2026-11-17:** the binary was analysed with it. Only the glyph classifier path (§5a)
  has been decompiled so far. Steps 1–3 and 5–7 of §5 are untraced.
- **Pipeline ordering (§5) is inferred** apart from §5a. Treat the other step boundaries as
  hypotheses to confirm.
- ~~No OCR engine found~~ **Refuted** (§5a): vector glyphs are rasterised and classified
  by Myriad's own template OCR. Still unresolved: whether *raster images* embedded in the PDF
  (scanned scores) go through the same OCR. `IsCollecteBmpOCR` only collects training bitmaps.
- **Not executed.** No runtime observation, no files written by the app, no trial conversion.
  Everything about exported XML/audio is read from format strings, not from produced files.
- **Template/symbol tables: located** (§5b): `Contents/Data/OCRData/*.flt`, plain text. Their
  internal scoring (MeanSquare distance normalisation, Mixte extra features) is not decompiled.
- **Registration cryptography unanalysed** (`FastValideLicenseGenerique` internals).

---

## 12. Suggested next steps (ordered by value per effort)

1. **Confirm output behaviour empirically.** Run the app's own headless mode on a demo PDF under
   Rosetta, capture the MusicXML/SVG/audio it writes, then diff the recognition result against
   the bundled demo scores. This validates/refutes §5 far more cheaply than decompilation.
   Command shape: `Contents/MacOS/PDFtoMusic "Contents/PDFtoMusicDemos/Bach BWV847.pdf" -mw_exportWav 1`.
   (Writes to disk and requires an interactive licence state — verify with the operator first.)
2. **Decompile the hot path.** The engine is ready: Ghidra 12.1.4 at
   `/Users/jsph/tools/ghidra_12.1.4_PUBLIC`, with a hand-built Mach-O arm64 decompiler native at
   `Ghidra/Features/Decompiler/os/mac_arm_64/decompile`. The PUBLIC zip ships no mac native and
   the build is easy to get wrong: the Ghidra-spawned binary is target `ghidra_opt`
   (`-D__GHIDRA__`, IPC), **not** `decomp_opt` (`-D__TERMINAL__`, console) — installing the latter
   fails as "Decompiler process failed to launch". Build from
   `Ghidra/Features/Decompiler/src/decompile/cpp` with `CPLUS_INCLUDE_PATH`/
   `LIBRARY_PATH=/opt/homebrew/opt/binutils`, `BFDLIB=<full path to libbfd dylib>`, and
   `ARCH_TYPE="-arch arm64"` (the Makefile hardcodes x86_64; clear `com_opt`/`ghi_opt` first).
   The `rea` server is registered for client `freebuff` in `/Users/jsph/.agents/mcp.json` with
   `GHIDRA_INSTALL_DIR` and `JAVA_HOME` (JDK 21) in its env. The target is x86_64-only and thin,
   so it imports directly; Ghidra v1 rejects *universal* Mach-O, so `lipo -thin` first.
   Prime targets: `DetermineGlyphe`, `AppliqueSymboleCorrection`,
   `CvtConvertedGlyphEnBreakSymbol`, `DrawGlyphType3`, `PDFSaveMusicXML`.
3. **Recover the symbol/template tables.** Find where the glyph signatures live: search
   `__DATA`/`__DATA_CONST` for the observed French identifier strings and walk xrefs from
   `DetermineGlyphe` once a disassembly exists.
4. **Map the MusicXML fidelity limits.** Instrument the exports (`%ld slur(s) lost`,
   `Beam level error`, `Les slurs sont en miroir`, `Les tuplets necesittent une ligne`) to
   quantify what the recognizer drops — these messages are the app's own error accounting.
5. **Document the container formats properly.** `Wacam/*.rsr` (generic widget resources),
   `VirtualSinger/Data/*.rsr` (voice bank), `VoiceFragments.vsv`, `*.prv`: parse the
   `00 00 01 00` + offset-table scheme and the `FF` + 4CC chunk scheme (`.vph`, `.vpl`).
6. **Licence flow:** trace `FastValideLicenseGenerique` and whether `% PDFtoMusic 64-bit licence`
   is a watermark inserted into exports (relevant if outputs are compared across editions).

---

## 13. Runtime symptom catalogue (French/English diagnostics, verbatim)

Useful as breakpoints/trace anchors when debugging or when reading crash logs:

```
DetermineGlyphe : possible confusion fonte %ld caractere %c et %c
DrawGlyphType1|Type1C|Type3|TrueType idGlyphe %d hors borne
Erreur glyphe %d debordement
CvtConvertedGlyphEnBreakSymbol mauvais caractere
CvtConvertedGlyphEnOctaveShift mauvais caractere
AppliqueSymboleCorrection/CORRECTION_KEY wrong part number
SauveSymbolesCorrection: not defined tag
Les slurs sont en miroir           ("slurs are mirrored")
Les tuplets necesittent une ligne  ("tuplets need a line")
%ld slur(s) lost
GetIconeGrandeTaille: icon %d out of range
AcamSVGDisplayCustomChars : unicode '%x' not found in font '%s'
AddPDFObjectsToSVG: bad kind
```

---

*End of report. Reproduce §2–§9 with the commands in §10; continue with §12.*
