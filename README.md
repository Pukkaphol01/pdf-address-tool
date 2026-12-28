# PDF Address Tool

A static page. Files are read in the browser and are never uploaded.

`update.mjs` downloads a public list every day and writes it, encrypted, to `data.js`.

PDF text is read with [PDF.js](https://mozilla.github.io/pdf.js/) (Apache 2.0, see LICENSE-pdfjs.txt).
