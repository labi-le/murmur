# Upstream client review prompt

Send the text below to an agent as a standalone task, or hand the agent this file path. The agent compares other proxy clients against `murmur` and returns a proposal for the maintainer. It changes no code and starts nothing until the maintainer picks items.

---

## Task

Review other proxy and VPN clients for features and bug fixes that `murmur` should adopt, and return a ranked proposal. This task only produces the proposal. Do not edit code, configuration or docs, and do not open issues or PRs. Implementation happens in follow-up tasks after the maintainer selects items.

## Context

- Repository: `/drive/code/RustroverProjects/murmur`. Read `AGENTS.md` first, then `docs/architecture.md`, `docs/protocols.md` and `docs/verification.md` as needed.
- Upstream projects, in priority order:
  1. `MetaCubeX/mihomo`, the main reference `murmur` follows. A local checkout lives at `/drive/code/GolandProjects/mihomo` when present.
  2. `SagerNet/sing-box`.
  3. `XTLS/Xray-core`.
  4. When the protocol is involved: `apernet/hysteria`, `EAimTY/tuic`, `v2fly/v2ray-core`.
- If the task names a range, use it. Otherwise find the sync baseline yourself from the Git history of both repositories, the port commits, and any upstream version named in `docs/protocols.md` or murmur issues. When no baseline is recorded, state the version or commit you chose and why before listing changes, so the maintainer can correct it. Cover every release and commit from just after that baseline to the latest release, plus unreleased default-branch commits that fix a bug `murmur` shares.
- Use `gh` for releases, compare views and code search (`gh release list`, `gh release view <tag>`, `gh api repos/<owner>/<repo>/compare/<base>...<head>`, `gh search code`). When the source has to be quoted and no local checkout exists, shallow-clone it under `/tmp`.

## Method

1. Gather upstream changes since the baseline: release notes first, then commits skipped between releases, then updates in shared dependencies such as `utls` and protocol libraries.
2. For each candidate, check `murmur`'s code before calling it a gap. Give the implementing `path:line` and a quote. A release note may name a feature that already exists under another name. A limitation recorded in `docs/protocols.md` is a known deviation; propose changing it only with a concrete reason.
3. Check `murmur`'s issues and PRs, open and closed, so you do not re-propose shipped or rejected work. Link existing numbers instead of restating them.
4. Drop items that are already ported, out of scope (internal refactors, dependency bumps without behavior change), impossible under the invariants in `AGENTS.md`, or relevant only to a direction the task excludes. `murmur` implements both outbound clients and inbound listeners, so treat listener and server compatibility as in scope unless the task says the deployment is client-only.
5. Keep only user-visible behavior: protocol compatibility, interop fixes, browser fingerprint updates, new transport options, subscription converter support, crash, hang and leak fixes.
6. For each kept item record:
   - upstream repo, commit hash, release and the source file or line that proves the claim;
   - current behavior in `murmur`, with `path:line` and a quote, or `absent`;
   - the concrete breakage or missing capability, and who hits it (which server or client, subscription source, DPI);
   - expected effect and risk, including any `AGENTS.md` invariant or `docs/protocols.md` status it touches;
   - size (`S`, `M` or `L`) and target crate or crates;
   - how a future change would be verified (existing test module, new focused test, `tools/cargo-slot cargo test -p <crate>`, differential check), without running it now.
7. Order by benefit in real use: compatibility and interop fixes, fingerprint and DPI resistance, subscription parsing, new protocols, then parity for its own sake. Keep optional parity separate from fixes.

## Output

Answer in the language of the request (Russian for this maintainer), with:

- a short table of rejected candidates and one-line reasons;
- a ranked table of kept items: item, kind (fix or feature), upstream reference, gap in `murmur`, size;
- per-item detail as listed in step 6;
- a proposed split into implementation tasks, one coherent PR each;
- the upstream range covered (tags and commits) so the next run can start from there.

If nothing is worth doing, say so plainly.

## Rules

- Do not modify files, run builds or tests, or mutate Git state.
- Do not state reference behavior without a quote or line from source you actually read. If the source could not be read, mark the item unverified.
- Crates under "Unverified behaviour" in `AGENTS.md` rely on their own tests; phrase claims accordingly.
- Every proposal needs a source-backed gap. Leave speculative items out.
