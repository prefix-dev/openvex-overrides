# Adding an override

1. **Check the evidence.** An override must show that conda-forge's build is not
   vulnerable, not just that the risk is low. Good evidence:
   - the feedstock patch or backport, linked to its pull request or commit;
   - the upstream commit that introduced the vulnerable code, showing older
     releases lack it;
   - a distribution tracker (Debian, Ubuntu, Red Hat) reaching the same conclusion.
2. **Create the file** at
   `conda-forge/<first character>/<package>/<VULNERABILITY-ID>.json`, using the
   package name as it appears on conda-forge. Copy an existing document as a
   starting point and set `@id` to the file's GitHub URL.
3. **Pick the status.**
   - `fixed`: conda-forge's build contains a fix the advisory does not know
     about. Name the fixed version and first fixed `build_number`, and say in
     `status_notes` what was applied, with links.
   - `not_affected`: the vulnerable code is not in the listed versions. Pick a
     `justification` and explain the reasoning, with links, in `impact_statement`:

     | justification | Use when |
     | --- | --- |
     | `component_not_present` | The vulnerable component is not shipped in this package |
     | `vulnerable_code_not_present` | The component ships, but not the vulnerable code (for example, a release before it was added) |
     | `vulnerable_code_not_in_execute_path` | The code ships but cannot be reached |
     | `vulnerable_code_cannot_be_controlled_by_adversary` | The code runs, but an attacker cannot reach its input |
     | `inline_mitigations_already_exist` | A build option or patch neutralizes the flaw |
4. **Keep the products narrow.** List only the versions or builds the evidence
   covers. Use a `vers` range only when the evidence covers the whole range.
5. **Validate:** `uv run scripts/validate.py --fix --check-conda-forge`.
6. **Open a pull request.** A prefix.dev maintainer reviews the evidence before
   merging. Basilisk picks up merged changes on its next sync.

To withdraw an override, delete the file. To change one, edit it, increase
`version`, and set `last_updated`.

Only `not_affected` and `fixed` are accepted. `affected` and
`under_investigation` would add or flag matches rather than clear them, and this
repository does not support that.
