// SPDX-License-Identifier: BUSL-1.1
/**
 * The brand SVGs the site serves: the favicon (`/icons/favicon.svg`) and the
 * header logo (`/icons/logo.svg`). Copies of `assets/brand/mark-auto.svg` and
 * `assets/brand/logo-auto.svg`, the repo's one source for the logo; each follows
 * the viewer's light or dark setting through its own `<style>`. Change the files
 * there and copy them here: test/site/brand-assets.node.test.ts pins them equal.
 */

export const FAVICON_SVG =
  "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"30 5 330 330\" role=\"img\" aria-label=\"Papers Please\"><style>.b{fill:#1C1A19}.d{fill:#FFF8F2}.c{fill:#FF5A3C}.t{fill:#1C1A19}.tc{fill:#FF5A3C}@media (prefers-color-scheme:dark){.b{fill:#FFF8F2}.d{fill:#1C1A19}.c{fill:#EE4426}.t{fill:#F4EEE8}.tc{fill:#FF7A5E}}</style><path class=\"b\" d=\"M140 50H250A100 100 0 0 1 250 250H120L90 276C98 262 98 250 86 238A100 100 0 0 1 140 50Z\"/><g class=\"d\"><circle cx=\"126\" cy=\"146\" r=\"20\"/><circle cx=\"186\" cy=\"146\" r=\"20\"/></g><path class=\"c\" transform=\"translate(246 146) scale(21)\" d=\"M-1 0A1 1 0 1 1 1 .05C1 1.2 .3 2 -.7 2.3L-.85 1.95C-.2 1.6 .1 1.3 .15 .98C-.5 1.05 -1 .55 -1 0Z\"/></svg>";

export const LOGO_SVG =
  "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"36 44 980 240\" role=\"img\" aria-label=\"Papers Please\"><style>.b{fill:#1C1A19}.d{fill:#FFF8F2}.c{fill:#FF5A3C}.t{fill:#1C1A19}.tc{fill:#FF5A3C}@media (prefers-color-scheme:dark){.b{fill:#FFF8F2}.d{fill:#1C1A19}.c{fill:#EE4426}.t{fill:#F4EEE8}.tc{fill:#FF7A5E}}</style><path class=\"b\" d=\"M140 50H250A100 100 0 0 1 250 250H120L90 276C98 262 98 250 86 238A100 100 0 0 1 140 50Z\"/><g class=\"d\"><circle cx=\"126\" cy=\"146\" r=\"20\"/><circle cx=\"186\" cy=\"146\" r=\"20\"/></g><path class=\"c\" transform=\"translate(246 146) scale(21)\" d=\"M-1 0A1 1 0 1 1 1 .05C1 1.2 .3 2 -.7 2.3L-.85 1.95C-.2 1.6 .1 1.3 .15 .98C-.5 1.05 -1 .55 -1 0Z\"/><text class=\"t\" x=\"362\" y=\"196\" font-family=\"system-ui, -apple-system, 'Helvetica Neue', Arial, sans-serif\" font-size=\"104\" font-weight=\"700\" letter-spacing=\"-3\">papers<tspan class=\"tc\">,</tspan> please</text></svg>";
