# i18n kit (Chinese → English fork)

This fork is English-only. Everything here keeps it that way across upstream
updates.

## Files
- `zh-en-map.json` — ~2,800 zh→en string pairs mined from this fork's own
  translation commits (`mine-map.py`). This is the durable memory of the
  translation work; the actual translations live applied in the source.
- `scan-han.py` — audit. Lists every remaining user-facing Chinese string
  literal (Go: non-test, non-log lines; skips data-handle tables by flagging
  only lines worth eyeballing). Exit 1 if anything is found.
- `apply-map.py` — re-applies the map to quoted Go literals after merging
  upstream changes, then you rebuild and test.
- `mine-map.py` — re-mines the map from git history if the JSON is ever lost.

## Update-day workflow (when upstream ships a release)
```
git fetch upstream
git merge upstream/main          # rerere auto-resolves repeats
# resolve conflicts: keep our English side; check upstream logic changes
python3 tools/i18n/apply-map.py  # re-translate strings the merge resurrected
go build ./... && go test ./...
python3 tools/i18n/scan-han.py   # whatever it lists is the entire delta:
                                 # usually a handful of strings — hand-translate
git add -A && git commit && git push fork main
```

## Policy notes
- Literal tables that MATCH upstream Chinese tool output (severity maps,
  是/否 workflow branch labels, synonym stop-word tables) must stay Chinese —
  they are data handles, not UI. After a bulk pass, `git checkout` those
  specific lines back (the scanner lists them; restore by hand if broken).
- New strings added by upstream features are the only thing that ever needs
  human translation.
