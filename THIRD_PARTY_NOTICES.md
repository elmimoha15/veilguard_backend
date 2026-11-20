# Third-party notices

Veilguard runs the following open source tools as separate, unmodified programs
inside its scan worker, and shows results that include third-party data. Their
licenses and the credits they ask for are below. See
`docs/THIRD_PARTY_SCANNERS.md` for the license audit behind this list.

---

## gitleaks (secret scanning)

Source: https://github.com/gitleaks/gitleaks (pinned version in `worker/Dockerfile`)
License: MIT

```
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## osv-scanner (dependency scanning)

Source: https://github.com/google/osv-scanner (pinned version in `worker/Dockerfile`)
License: Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0
Used unmodified.

## Opengrep (code pattern scanning)

Source: https://github.com/opengrep/opengrep (pinned version in `worker/Dockerfile`)
License: GNU Lesser General Public License v2.1. Copyright (C) 2019 to 2024
Semgrep Inc., and the Opengrep contributors. The full license text ships in the
worker image at `vendor/licenses/opengrep-LICENSE`.
Used unmodified, run as a separate program. It runs only Veilguard's own rules
(`veilguard-scanner/opengrep-rules`); no third party rule library is used.

## Firebase security rules linter

Source: https://github.com/firebase/eslint-tools (`@firebase/eslint-plugin-security-rules`,
pinned exactly in `veilguard-scanner/package.json`)
License: Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0
Used unmodified, through ESLint (MIT) and the ANTLR4 runtime (BSD-3-Clause).
Veilguard uses its parser to tell when a Firebase rules file will not deploy.

## Nuclei and nuclei-templates (live site checks, Launch Check only)

Source: https://github.com/projectdiscovery/nuclei and
https://github.com/projectdiscovery/nuclei-templates (pinned versions in `worker/Dockerfile`)
License: MIT. The full text ships in the worker image at `vendor/licenses/nuclei-LICENSE`.

```
MIT License

Copyright (c) 2025 ProjectDiscovery, Inc.
```

Used unmodified. Only the hand-picked templates listed in
`worker/nuclei-templates.sha256` are installed and run; results are shown with
Veilguard's own wording.

## splinter (Supabase database checks)

Source: https://github.com/supabase/splinter (pinned commit in `worker/Dockerfile`)
Used unmodified. Run read-only against the connected project; findings are
shown with Veilguard's own wording.

```
The PostgreSQL License

Copyright (c) 2024, Supabase

Permission to use, copy, modify, and distribute this software and its documentation for any purpose, without fee, and without a written agreement is hereby granted, provided that the above copyright notice and this paragraph and the following two paragraphs appear in all copies.

IN NO EVENT SHALL Supabase BE LIABLE TO ANY PARTY FOR DIRECT, INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, INCLUDING LOST PROFITS, ARISING OUT OF THE USE OF THIS SOFTWARE AND ITS DOCUMENTATION, EVEN IF Supabase HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Supabase SPECIFICALLY DISCLAIMS ANY WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE. THE SOFTWARE PROVIDED HEREUNDER IS ON AN "AS IS" BASIS, AND Supabase HAS NO OBLIGATIONS TO PROVIDE MAINTENANCE, SUPPORT, UPDATES, ENHANCEMENTS, OR MODIFICATIONS.
```

## Vulnerability data shown with dependency findings

Veilguard only shows advisories from these sources (operating-system feeds and
non-commercial or share-alike sources are filtered out by the scanner):

| Source | License | Credit |
|---|---|---|
| GitHub Advisory Database, https://github.com/github/advisory-database | CC-BY 4.0, https://creativecommons.org/licenses/by/4.0/ | "Vulnerability data: GitHub Advisory Database (CC-BY 4.0)" shown with each finding |
| PyPA Advisory Database, https://github.com/pypa/advisory-database | CC-BY 4.0 | Shown with each finding that uses it |
| Go Vulnerability Database, https://pkg.go.dev/vuln | CC-BY 4.0 | Shown with each finding that uses it |
| RustSec Advisory Database, https://rustsec.org | CC0 1.0 | Shown with each finding that uses it |
| OpenSSF Malicious Packages, https://github.com/ossf/malicious-packages | Apache License 2.0 | Shown with each finding that uses it |
| OSV.dev, https://osv.dev | Data served by OSV.dev under each source's license | Shown with each finding that uses it |

Veilguard shows advisory identifiers and versions, and writes its own plain
English description; it does not change the advisory records themselves.
