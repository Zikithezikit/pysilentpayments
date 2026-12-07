<!--
One issue (or smaller) per PR, opened against `dev` from a
`<type>/<issue>-<short-name>` branch. Title in Conventional Commits style
(feat:|fix:|security:|test:|docs:|ci:|build:). Fold review fixes into the
commit that introduced the problem (--fixup + autosquash). Mark checklist
items n.a. where they don't apply and say why.
-->

## What does this PR do?

## How was it tested?

<!--
Record what you ran and the results. Every commit must pass on its own:

scripts/check.sh
git rebase --exec scripts/check.sh dev
-->

## Checklist (from AGENTS.md)

- [ ] BIP-352 steps named in code for new protocol logic
- [ ] Official vectors pass; none skipped or edited
- [ ] No secret-dependent branches or indexing in our code; no secrets in errors, logs or reprs
- [ ] Secret intermediates wiped on all paths
- [ ] Inputs validated before secret-dependent work; a negative test per validation branch
- [ ] No new runtime deps; no new deviation from CODING_STANDARD.md (or it is in the register)
- [ ] No magic numbers: sizes, limits and counts are named, documented constants
- [ ] scripts/check.sh green on every commit (`git rebase --exec`)
- [ ] Review fixes folded into the commits they fix; rebased on current `dev`
- [ ] CHANGELOG updated (if user-visible)
- [ ] Sources checked: <url>, <date>, <result>
